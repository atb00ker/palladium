/** What a permission is, for someone who has never used AppArmor. */
export type Lesson = {
  title: string;
  what: string;
  allow: string;
  block: string;
  /** When a person would want to touch it. */
  tip: string;
  /** How AppArmor writes it, for reading further. */
  term: string;
};

/** By the label of the choice in Add Rule. */
export const LESSONS: Record<string, Lesson> = {
  File: {
    title: "File Access",
    what: "Every application you start can normally open any file that you can open. AppArmor can decide this for each application and each file.",
    allow:
      "The application can read the file and change it if you allow writes. Your ordinary file permissions still apply.",
    block:
      "The application cannot open the file even if you own it. This rule leaves other applications unaffected.",
    tip: "Block access to sensitive files the application does not need, such as a password list.",
    term: '"/home/alex/notes.txt" r,',
  },
  Folder: {
    title: "Folder Access",
    what: "One rule for everything in a folder. You choose whether it also reaches the folders inside.",
    allow: "The application can open what is in the folder now and what you put there later.",
    block: "The application cannot open anything the rule covers. A block wins over every allow.",
    tip: "Consider blocking access to folders that contain private keys or photos.",
    term: '"/home/alex/.ssh/**" rwklmx,',
  },
  Program: {
    title: "Starting Programs",
    what: "Applications start other programs, for example to open a link or convert a picture. This decides which ones and with which limits.",
    allow:
      "The application can start the program. With the same rules, it is as limited as the application itself. Without any limits, it can do everything the application cannot.",
    block: "Starting the program fails. Parts of the application that depend on it stop working.",
    tip: "Block terminals and shells for applications that only show content.",
    term: '"/usr/bin/convert" ix,',
  },
  "Shared Rules": {
    title: "Shared Rules From Your System",
    what: "Your distribution ships ready-made rule files, for example for fonts or sound. AppArmor calls them abstractions.",
    allow: "The application follows all rules in the file, including changes from system updates.",
    block: "These files mostly allow things. To block, use your own rule set instead.",
    tip: "Useful when an application with strict rules cannot play sound or show fonts.",
    term: "include <abstractions/fonts>",
  },
  "Rule Set": {
    title: "Rule Sets",
    what: "A named list of your own rules that several applications share. Palladium stores it as an AppArmor abstraction.",
    allow:
      "The application follows every rule in the set. Changes to the set affect every application that uses it.",
    block: "Removing the set from an application removes all the rules it contributed.",
    tip: "Keep one default set with the blocks every new application should have.",
    term: "include <abstractions/palladium/default-rules>",
  },
  Network: {
    title: "Internet and Network",
    what: "AppArmor can control whether an application connects to the internet or your local network.",
    allow:
      "The application can connect anywhere and accept connections. AppArmor cannot limit it to one website.",
    block:
      "The application works offline only. It cannot send your data out, download updates or show ads.",
    tip: "Block it for applications that have no need for it, such as a calculator or a photo viewer.",
    term: "network inet stream,",
  },
  "D-Bus": {
    title: "Talking to Desktop Services",
    what: "Applications use D-Bus to communicate with each other and with desktop services that handle notifications, passwords and network settings.",
    allow: "The application can use the service you name, as far as the service itself lets it.",
    block:
      "Messages to that service are refused. The feature behind it stops working in this application.",
    tip: "Block org.freedesktop.secrets to keep an application away from your saved passwords.",
    term: 'dbus send bus=session peer=(name="org.freedesktop.secrets"),',
  },
  "Unix Socket": {
    title: "Local Connections Between Programs",
    what: "Programs on the same machine can talk through a named connection point, without the network.",
    allow: "The application can connect to that name, or offer it to others.",
    block:
      "Without an allow, an application with strict rules cannot connect. There is no separate block.",
    tip: "Only needed when an application with strict rules cannot reach another program.",
    term: 'unix (connect, send, receive) peer=(addr="@name"),',
  },
  Signals: {
    title: "Signals",
    what: "Signals are short messages between running programs, such as stop, continue or reload.",
    allow: "The application can stop or pause the other program, or be stopped by it.",
    block:
      "The signal is refused. An application that blocks being stopped can only be ended by an administrator.",
    tip: "Mostly useful for background services that manage others.",
    term: "signal send set=(term) peer=unconfined,",
  },
  "Process Inspection": {
    title: "Looking Into Other Programs",
    what: "Debuggers look into a running program and can change it. Malware does the same to steal passwords.",
    allow:
      "The application can read, or fully control, the other program and everything it holds in memory.",
    block:
      "The application cannot see inside other programs. Debuggers and some game tools need this.",
    tip: "Block control of unconfined programs for anything that is not a debugger.",
    term: "ptrace trace peer=unconfined,",
  },
  Capability: {
    title: "Administrator Privileges",
    what: "Linux splits the power of the administrator into about forty privileges, such as changing the clock or the network.",
    allow:
      "The application may use the privilege if it already runs with it. AppArmor never hands out new privileges.",
    block: "Even when the application runs as administrator, this one thing fails.",
    tip: "Most desktop applications have none of these, so this matters mainly for services.",
    term: "capability net_admin,",
  },
  Mounts: {
    title: "Attaching Disks and Folders",
    what: "Mounting makes a disk, an image or another folder appear at a place in your files.",
    allow:
      "The application can change what a folder contains, which can lead other rules to the wrong files.",
    block:
      "The application cannot attach or detach it. AppImages mount themselves when they start.",
    tip: "Leave it alone unless you run disk or container tools.",
    term: 'mount fstype=tmpfs "tmpfs" -> "/srv/x/",',
  },
  "User Namespaces": {
    title: "User Namespaces",
    what: "A user namespace is a private room in which a program looks like the administrator, without being one outside. Browsers and containers build their sandbox in it.",
    allow:
      "The application can build its own sandbox. It also reaches parts of the kernel that ordinary programs do not, where security holes have been found.",
    block:
      "That part of the kernel stays closed. Browsers, Electron applications and container tools may refuse to start or run without their sandbox.",
    tip: "Allow it for browsers and container tools. Block it for everything else.",
    term: "userns create,",
  },
  "I/O Ring": {
    title: "I/O Ring",
    what: "An I/O ring lets an application submit many file or network requests to Linux at once. AppArmor controls two advanced options.",
    allow:
      "Depending on the option, the application can use a kernel thread to check for new requests or submit requests with different credentials.",
    block:
      "The selected option is unavailable. Ordinary file and network access still follows its own rules.",
    tip: "Desktop applications rarely need these options. Some databases do.",
    term: "io_uring sqpoll,",
  },
  "Resource Limit": {
    title: "Resource Limits",
    what: "A ceiling on what each process of the application may use, such as memory, open files or processor time.",
    allow: "Below the ceiling nothing changes.",
    block:
      "At the ceiling the application gets an error or is stopped. Too low a value makes it crash.",
    tip: "Set a memory limit for an application that uses too much RAM.",
    term: "set rlimit nofile <= 1024,",
  },
};
