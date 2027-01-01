# Palladium: Desktop

The Tauri 2 window for Linux, a small shell around the `apps/web` build. It runs as the normal user and never as root.

| Part | Where |
| --- | --- |
| Entry point | `src/main.rs` |
| Commands for the web app | `src/commands.rs`: profiles, review, check, apply and the desktop's file pickers |
| Configuration | `tauri.conf.json` (window, Content Security Policy) and permissions in `capabilities/` |
| Tests | `tests/config.rs` (no remote origin, no extra permission) and `tests/rules.rs` (the engine accepts what the forms write) |
| Icons | `icons/`, made from `icon.svg` |

`make deb rpm` builds the packages with the scripts in [`packaging`](packaging), because they also install the root helper and its polkit action. Each comes a second time as `palladium-helper`, without the window.

`make appimage` builds the portable window with Tauri's bundler. It carries the WebKitGTK of the machine it is built on and needs that glibc or a newer one, so CI builds it on Ubuntu 22.04. The [tools it needs](../../docs/releasing.md#the-appimage-tools) come with fixed checksums. It holds no helper. The engine starts the system's programs with a clean environment, because the AppImage points `LD_LIBRARY_PATH` and other variables at its own files.

`make flatpak` wraps the same window as the packages in a Flatpak on the GNOME runtime. It needs `flatpak`, and `librsvg2-common` to check the icon. Inside it `src/commands.rs` reaches the machine only through the [host service](../../docs/flatpak.md).

## Linux Setup

Install the system libraries once on Debian or Ubuntu. The [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) list other distributions.

```sh
sudo apt-get install libwebkit2gtk-4.1-dev clang libbpf-dev
```

| Command | Does |
| --- | --- |
| `make dev` | Runs the web dev server (:4000) and the window around it, with hot reload |
| `make build` | Builds the window, the root helper and `palladiumctl` |

`make dev` shows the installed profiles. Applying a change needs the installed helper, so it stays unavailable until a package is installed.
