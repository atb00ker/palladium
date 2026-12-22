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
    what: "Every app you start can normally open any file that you can open. AppArmor can decide this for each app and each file.",
    allow:
      "The app can read the file, and change it if you choose so. Your ordinary file permissions still apply.",
    block:
      "The app gets an error when it opens the file, even though you own it. Other apps still can.",
    tip: "Block files an app has no business with, such as a password list.",
    term: '"/home/alex/notes.txt" r,',
  },
  Folder: {
    title: "Folder Access",
    what: "One rule for everything in a folder. You choose whether it also reaches the folders inside.",
    allow: "The app can open what is in the folder now and what you put there later.",
    block: "The app cannot open anything the rule covers. A block wins over every allow.",
    tip: "Block the folders with your keys and private photos. That stops most damage a bad app can do.",
    term: '"/home/alex/.ssh/**" rwklmx,',
  },
  Program: {
    title: "Starting Programs",
    what: "Apps start other programs, for example to open a link or convert a picture. This decides which ones and with which limits.",
    allow:
      "The app can start the program. With the same rules, it is as limited as the app itself. Without any limits, it can do everything the app cannot.",
    block: "Starting the program fails. Parts of the app that depend on it stop working.",
    tip: "Block terminals and shells for apps that only show content.",
    term: '"/usr/bin/convert" ix,',
  },
  "Shared Rules": {
    title: "Shared Rules From Your System",
    what: "Your distribution ships ready-made rule files, for example for fonts or sound. AppArmor calls them abstractions.",
    allow: "The app gets everything the file lists, also after a system update changes the file.",
    block: "These files mostly allow things. To block, use your own rule set instead.",
    tip: "Useful when an app with strict rules cannot play sound or show fonts.",
    term: "include <abstractions/fonts>",
  },
  "Rule Set": {
    title: "Rule Sets",
    what: "A named list of your own rules that several apps share. Palladium stores it as an AppArmor abstraction.",
    allow: "The app follows every rule in the set. Changing the set changes all apps that use it.",
    block: "Taking the set out of an app removes all of its rules from that app at once.",
    tip: "Keep one default set with the blocks every new app should have.",
    term: "include <abstractions/palladium/default-rules>",
  },
  Network: {
    title: "Internet and Network",
    what: "Apps reach the internet and your home network through network connections. AppArmor allows or blocks them for the whole app.",
    allow:
      "The app can connect anywhere and accept connections. AppArmor cannot limit it to one website.",
    block:
      "The app works offline only. It cannot send your data out, download updates or show ads.",
    tip: "Block it for apps that have no need for it, such as a calculator or a photo viewer.",
    term: "network inet stream,",
  },
  "D-Bus": {
    title: "Talking to Desktop Services",
    what: "D-Bus is how apps talk to each other and to the desktop: notifications, passwords, media keys, network settings.",
    allow: "The app can use the service you name, as far as the service itself lets it.",
    block: "Messages to that service are refused. The feature behind it stops working in this app.",
    tip: "Block org.freedesktop.secrets to keep an app away from your saved passwords.",
    term: 'dbus send bus=session peer=(name="org.freedesktop.secrets"),',
  },
  "Unix Socket": {
    title: "Local Connections Between Programs",
    what: "Programs on the same machine can talk through a named connection point, without the network.",
    allow: "The app can connect to that name, or offer it to others.",
    block: "Without an allow, an app with strict rules cannot connect. There is no separate block.",
    tip: "Only needed when an app with strict rules cannot reach another program.",
    term: 'unix (connect, send, receive) peer=(addr="@name"),',
  },
  Signals: {
    title: "Signals",
    what: "Signals are short messages between running programs, such as stop, continue or reload.",
    allow: "The app can stop or pause the other program, or be stopped by it.",
    block:
      "The signal is refused. An app that blocks being stopped can only be ended by an administrator.",
    tip: "Mostly useful for background services that manage others.",
    term: "signal send set=(term) peer=unconfined,",
  },
  "Process Inspection": {
    title: "Looking Into Other Programs",
    what: "Debuggers look into a running program and can change it. Malware does the same to steal passwords.",
    allow:
      "The app can read, or fully control, the other program and everything it holds in memory.",
    block: "The app cannot see inside other programs. Debuggers and some game tools need this.",
    tip: "Block control of unconfined programs for anything that is not a debugger.",
    term: "ptrace trace peer=unconfined,",
  },
  Capability: {
    title: "Administrator Privileges",
    what: "Linux splits the power of the administrator into about forty privileges, such as changing the clock or the network.",
    allow:
      "The app may use the privilege if it already runs with it. AppArmor never hands out new privileges.",
    block: "Even when the app runs as administrator, this one thing fails.",
    tip: "Most desktop apps have none of these, so this matters mainly for services.",
    term: "capability net_admin,",
  },
  Mounts: {
    title: "Attaching Disks and Folders",
    what: "Mounting makes a disk, an image or another folder appear at a place in your files.",
    allow:
      "The app can change what a folder contains, which can lead other rules to the wrong files.",
    block: "The app cannot attach or detach it. AppImages mount themselves when they start.",
    tip: "Leave it alone unless you run disk or container tools.",
    term: 'mount fstype=tmpfs "tmpfs" -> "/srv/x/",',
  },
  "User Namespaces": {
    title: "User Namespaces",
    what: "A user namespace is a private room in which a program looks like the administrator, without being one outside. Browsers and containers build their sandbox in it.",
    allow:
      "The app can build its own sandbox. It also reaches parts of the kernel that ordinary programs do not, where security holes have been found.",
    block:
      "That part of the kernel stays closed. Browsers, Electron apps and container tools may refuse to start or run without their sandbox.",
    tip: "Allow it for browsers and container tools. Block it for everything else.",
    term: "userns create,",
  },
  io_uring: {
    title: "Fast Input and Output",
    what: "io_uring lets a program hand many file and network requests to the kernel at once. These rules cover two of its special options.",
    allow: "The app can keep a kernel thread busy for it, or act with another task's identity.",
    block: "Only these options fail. Ordinary file and network use goes on.",
    tip: "Desktop apps rarely need it. Some databases do.",
    term: "io_uring sqpoll,",
  },
  "Resource Limit": {
    title: "Resource Limits",
    what: "A ceiling on what each process of the app may use, such as memory, open files or processor time.",
    allow: "Below the ceiling nothing changes.",
    block: "At the ceiling the app gets an error or is stopped. Too low a value makes it crash.",
    tip: "Handy for an app that sometimes eats all your memory.",
    term: "set rlimit nofile <= 1024,",
  },
};
