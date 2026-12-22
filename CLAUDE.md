# CLAUDE.md

Before starting a substantial task, check the current [DotMCP development working agreement](https://github.com/atb00ker/dotmcp/blob/main/development/CLAUDE.md) and its linked rules and skills on the default branch. If DotMCP is unavailable, use the owner's reviewed brief and the instructions below, and report the access limitation.

Palladium: a Linux desktop editor for AppArmor permissions. A Rust engine with a root helper, and a GTK window that moves to the RustInit web and Tauri layout next. The [README](README.md#development) maps the folders.

## Commands

| Command | Checks |
| --- | --- |
| `make check` | rustfmt, Clippy (`-D warnings`), Rust tests |
| `xvfb-run -a make test-desktop` | The GTK window and its adapter |
| `make test-enforcement` | Every kind of rule against a real kernel in a virtual machine (`KERNEL=<image>` picks one) |
| `make deb rpm` | Packages in `target/packages` |

Run `make check` before considering work done, and `make test-enforcement` after changing what a rule renders to or how one is applied. Never run `make install`, `make uninstall` or `scripts/tests/package.sh` on a person's machine.

## Non-Negotiables

- The desktop never runs as root. Only `apps/helper` does, through polkit, and it rechecks everything. A request carries a filename, a revision and typed rules, never a path to policy, a command or raw policy text.
- `packages/domain` does no IO. Every value a rule writes into policy text goes through `rule/literal.rs`.
- A rule the kernel, parser or feature ABI would ignore is refused, not loaded. A new kind of rule needs an entry in `features.rs`, a case in `tests/enforcement` and a row in [docs/coverage.md](docs/coverage.md).
- Vendor files and administrator text in `local/` stay byte for byte as they were.
- Before `1.0.0` there is no backward compatibility: no shims or fallbacks, delete old code when it is replaced.
- No em-dashes in docs, comments or commit messages.
