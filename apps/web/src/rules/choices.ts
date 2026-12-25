import type { Option } from "@web/rules/fields";
import type { IconType } from "react-icons";
import {
  LuBoxes,
  LuCable,
  LuCpu,
  LuFile,
  LuFolder,
  LuGauge,
  LuHardDrive,
  LuKeyRound,
  LuLayers,
  LuLibrary,
  LuMessageSquare,
  LuNetwork,
  LuRadio,
  LuSearch,
  LuSquareTerminal,
} from "react-icons/lu";

/** One entry of Add Rule. Related kinds share an entry and differ by a choice in the form. */
export type Choice = {
  label: string;
  group: string;
  description: string;
  icon: IconType;
  /** The engine's name for what the kernel must enforce, or nothing when every kernel does. */
  category: string | null;
  /** What the choice between the kinds is called. */
  kindLabel: string;
  kinds: [Option, ...Option[]];
};

function only(value: string): [Option] {
  return [{ value, label: value }];
}

export const CHOICES: Choice[] = [
  {
    label: "File",
    group: "Files and Programs",
    description: "Read, change or block one file.",
    icon: LuFile,
    category: "files",
    kindLabel: "",
    kinds: only("file"),
  },
  {
    label: "Folder",
    group: "Files and Programs",
    description: "Read, change or block a folder and what is in it.",
    icon: LuFolder,
    category: "files",
    kindLabel: "Folder Scope",
    kinds: [
      {
        value: "folder",
        label: "Folder and All Subfolders",
        hint: "Covers this folder and its contents at every level.",
      },
      {
        value: "children",
        label: "Folder and Direct Files",
        hint: "Covers this folder and files immediately inside it.",
      },
      {
        value: "directory",
        label: "Folder Only",
        hint: "Covers the folder entry itself, such as listing names.",
      },
    ],
  },
  {
    label: "Program",
    group: "Files and Programs",
    description: "Choose whether and how the application may start another program.",
    icon: LuSquareTerminal,
    category: "execution",
    kindLabel: "",
    kinds: only("execute"),
  },
  {
    label: "Rule Set",
    group: "Files and Programs",
    description: "Follow a list of rules that several applications share.",
    icon: LuLayers,
    category: null,
    kindLabel: "",
    kinds: only("set"),
  },
  {
    label: "Shared Rules",
    group: "Files and Programs",
    description: "Use a rule file from your system, such as fonts.",
    icon: LuLibrary,
    category: null,
    kindLabel: "",
    kinds: only("abstraction"),
  },
  {
    label: "Network",
    group: "Communication",
    description: "Allow or block the internet and your home network.",
    icon: LuNetwork,
    category: "network sockets",
    kindLabel: "",
    kinds: only("network"),
  },
  {
    label: "D-Bus",
    group: "Communication",
    description: "Talk to desktop and system services.",
    icon: LuMessageSquare,
    category: "dbus",
    kindLabel: "",
    kinds: only("dbus"),
  },
  {
    label: "Unix Socket",
    group: "Communication",
    description: "Reach another local program through a named abstract socket.",
    icon: LuCable,
    category: "abstract unix sockets",
    kindLabel: "",
    kinds: only("unix"),
  },
  {
    label: "Signals",
    group: "Communication",
    description: "Stop, continue or notify other programs.",
    icon: LuRadio,
    category: "signals",
    kindLabel: "",
    kinds: only("signal"),
  },
  {
    label: "Process Inspection",
    group: "Communication",
    description: "Look into or control another running program.",
    icon: LuSearch,
    category: "ptrace",
    kindLabel: "",
    kinds: only("ptrace"),
  },
  {
    label: "Capability",
    group: "System",
    description: "One of the powers an administrator has.",
    icon: LuKeyRound,
    category: "capabilities",
    kindLabel: "",
    kinds: only("capability"),
  },
  {
    label: "Mounts",
    group: "System",
    description: "Attach, mirror or detach filesystems.",
    icon: LuHardDrive,
    category: "mounts",
    kindLabel: "Operation",
    kinds: [
      { value: "mount", label: "Mount a Filesystem" },
      { value: "bind", label: "Show a Folder Elsewhere" },
      { value: "unmount", label: "Unmount" },
    ],
  },
  {
    label: "User Namespaces",
    group: "System",
    description: "The isolation browsers build their sandbox on.",
    icon: LuBoxes,
    category: "user namespaces",
    kindLabel: "",
    kinds: only("userns"),
  },
  {
    label: "I/O Ring",
    group: "System",
    description: "Control kernel polling and credential switching for batch requests.",
    icon: LuCpu,
    category: "io_uring",
    kindLabel: "",
    kinds: only("io_uring"),
  },
  {
    label: "Resource Limit",
    group: "System",
    description: "A ceiling on memory, open files or processor time.",
    icon: LuGauge,
    category: "resource limits",
    kindLabel: "",
    kinds: only("limit"),
  },
];

export const GROUPS = [...new Set(CHOICES.map((choice) => choice.group))];

export function findChoice(kind: string): Choice | undefined {
  return CHOICES.find((choice) => choice.kinds.some((option) => option.value === kind));
}
