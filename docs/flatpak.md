# Flatpak and Its Host Service

The Flatpak holds only the window. AppArmor belongs to the whole machine, and a sandbox cannot and should not reach it. So the `palladium-helper` package adds one service outside the sandbox, and that service is the only thing of the machine the window can talk to.

## What the Sandbox May Do

| Permission | For |
| --- | --- |
| Wayland, or X11 where there is no Wayland, and the graphics device | The window |
| Network | The assistant, only after you set a provider up |
| `io.github.atb00ker.PalladiumHost` on the session bus | Everything about this machine |

It has no access to your files, to `/etc`, to the system bus or to any other program, apart from the portals that every Flatpak has. `flatpak info --show-permissions io.github.atb00ker.palladium` lists the same.

The password store of the desktop is out of reach too. The Flatpak keeps a provider key in memory until you close the window.

## How a Change Travels

1. The window sends a typed question to `/usr/lib/palladium/host`. The session bus starts that program as your normal user when it is needed. It ends a minute after the last question.
2. For a change, the service starts `pkexec`, and polkit asks for an administrator password. This is the same prompt and the same action, `io.github.atb00ker.palladium.apply`, as in the packages.
3. The root helper checks everything again and applies the change. The answer, a refusal or a closed prompt goes back to the window.

No part of this runs as root before the password, and nothing root-owned keeps running.

## The Host API

One method, `Ask(version, question) -> answer`, on `/io/github/atb00ker/PalladiumHost`. Questions and answers are JSON. [`packages/host/src/call.rs`](../packages/host/src/call.rs) defines them.

| Question | Does |
| --- | --- |
| `overview`, `activity`, `review`, `proposals` | Shows apps, rules, blocked actions and waiting proposals |
| `check`, `check_addition`, `check_set`, `check_switch` | Compiles a change without applying it |
| `apply`, `change` | Applies one after the password |
| `pick`, `resolve`, `path_kind` | Shows the desktop's file picker, or says what a path leads to |
| `tool`, `dismiss_proposal` | Lets the assistant read and propose, and takes a proposal away |

No question names a command, a parser, a policy file by its path or raw policy text. An unknown question is refused.

The service shows the file picker itself, through the portal of the desktop. The window gets the path you chose and no access to what is behind it, so choosing your SSH folder to block it does not open it to the Flatpak.

Any program outside a sandbox that runs as you can ask this service too. It can do no more there than `palladiumctl` or your own shell. Another Flatpak needs the permission above.

The desktop, host service, and installed root helper must speak the same protocol and policy format. **This Machine** asks for a matching helper when it detects an older or incompatible installation. Practice Mode remains available.

## Without the Service

The window opens, says what to install and has Practice Mode. The file picker does not open then, so type a path instead.
