# CLAUDE.md

Before starting a substantial task, check the current [DotMCP development working agreement](https://github.com/atb00ker/dotmcp/blob/main/development/CLAUDE.md) and its linked rules and skills on the default branch. Follow the guidance relevant to the task alongside the user’s latest instructions and this repository’s instructions. If DotMCP is unavailable, use the owner’s reviewed brief and local guidance, and report the access limitation.

Start with the [DotMCP development working agreement](https://github.com/atb00ker/dotmcp/blob/main/development/CLAUDE.md). Follow its links for the current task, including planning, review and shipping. This file maps those steps to the workspace. When private DotMCP access is unavailable, use the owner's reviewed brief and the repository's own instructions.

Palladium: a Linux desktop editor for AppArmor permissions. A Rust engine with a root helper, and a GTK window that moves to the RustInit web and Tauri layout next.

## Workspace

| Area | Local guidance |
| --- | --- |
| Layout | [Folder map](README.md#development) |
| Rules and policy text | `packages/domain`, the [AppArmor guide](docs/apparmor.md) and the [coverage matrix](docs/coverage.md) |
| Applying and recovery | `packages/native`, `apps/helper` and [verification and recovery](docs/verification.md) |
| Command line | `apps/ctl` and [palladiumctl](docs/palladiumctl.md) |
| Maintenance | [Dependency updates](docs/dependency-updates.md) |

Read applicable [path rules](.claude/rules/) for the files you touch.

## Local Checks

Select checks using [DotMCP's verification guidance](https://github.com/atb00ker/dotmcp/blob/main/development/skills/run-checks/SKILL.md) and the repository's [CI path selection](scripts/ci-scope.sh). Run commands from the workspace root. `make help` lists all targets.

| Change | Commands |
| --- | --- |
| Markdown or rules | `npx --yes markdownlint-cli@0.50.1 "**/*.md" ".claude/**/*.md"`. Verify changed links and examples. |
| Rust | `make check` formats files, runs Clippy, the import path check and the tests |
| The GTK window and its adapter | `xvfb-run -a make test-desktop` |
| What a rule renders to or how one is applied | `make test-enforcement` tries every kind of rule against a real kernel in a virtual machine (`KERNEL=<image>` picks one) |
| Packaging | `make deb rpm` builds into `target/packages` |
| Dependencies | `make audit` checks advisories, licenses and sources against [`deny.toml`](deny.toml); the Security workflow runs it too |

Run `make check` before considering work done. If a check cannot run here, say so instead of skipping it silently.

## Palladium Rules

- The desktop never runs as root. Only `apps/helper` does, through polkit, and it rechecks everything. A request carries a filename, a revision and typed rules, never a path to policy, a command or raw policy text.
- `packages/domain` does no IO. Every value a rule writes into policy text goes through `rule/literal.rs`.
- A rule the kernel, parser or feature ABI would ignore is refused, not loaded. A new kind of rule needs an entry in `features.rs`, a case in `tests/enforcement` and a row in [docs/coverage.md](docs/coverage.md).
- Vendor files and administrator text in `local/` stay byte for byte as they were.
- Before `1.0.0` there is no backward compatibility: no shims or fallbacks, delete old code when it is replaced.
- No em-dashes in docs, comments or commit messages.

## Local Safeguards

- [Claude permissions](.claude/settings.json) govern local commands. Never run `make install`, `make uninstall` or `scripts/tests/package.sh` on a person's machine, and do not load AppArmor profiles there.
- `hooks/pre-push` refuses pushes that delete `main` or the remote's default branch. Turn it on once per clone with `git config --local core.hooksPath hooks`, and refresh the cached default after a branch change with `git remote set-head origin --auto`. The [local deletion helper](scripts/delete-merged-branch) requires verified ancestry. Follow [DotMCP shipping](https://github.com/atb00ker/dotmcp/blob/main/development/skills/ship-change/SKILL.md) for rebased changes.
