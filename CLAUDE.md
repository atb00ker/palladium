# CLAUDE.md

Before starting a substantial task, check the current [DotMCP development working agreement](https://github.com/atb00ker/dotmcp/blob/main/development/CLAUDE.md) and its linked rules and skills on the default branch. Follow the guidance relevant to the task alongside the user’s latest instructions and this repository’s instructions. If DotMCP is unavailable, use the owner’s reviewed brief and local guidance, and report the access limitation.

Start with the [DotMCP development working agreement](https://github.com/atb00ker/dotmcp/blob/main/development/CLAUDE.md). Follow its links for the current task, including planning, review and shipping. This file maps those steps to the workspace. When private DotMCP access is unavailable, use the owner's reviewed brief and the repository's own instructions.

Palladium: a Linux desktop editor for AppArmor permissions. A Rust engine with a root helper, and a web app in a Tauri window.

## Workspace

| Area | Local guidance |
| --- | --- |
| Layout | [Folder map](README.md#development) |
| Rules and policy text | `packages/domain`, the [AppArmor guide](docs/apparmor.md) and the [coverage matrix](docs/coverage.md) |
| Applying and recovery | `packages/native`, `apps/helper` and [verification and recovery](docs/verification.md) |
| Screens | `apps/web`, [page titles](.claude/rules/document-titles.md), [shared styles](.claude/rules/shared-css-styles.md) and [import paths](.claude/rules/import-paths.md) |
| Desktop window | [apps/dca](apps/dca/README.md) and [boundary checks](boundaries.config.mjs) |
| Command line | `apps/ctl` and [palladiumctl](docs/palladiumctl.md) |
| Flatpak | `packages/host`, `apps/host` and the [host service](docs/flatpak.md) |
| AI | `packages/tools`, `packages/assistant`, [assistant](docs/assistant.md) and [MCP](docs/mcp.md) |
| Releases | [Releasing](docs/releasing.md), only on the owner's word, and the [tested distributions](docs/distributions.md) |
| Maintenance | [Dependency updates](docs/dependency-updates.md) |

Read applicable [path rules](.claude/rules/) for the files you touch.

## Local Checks

Select checks using [DotMCP's verification guidance](https://github.com/atb00ker/dotmcp/blob/main/development/skills/run-checks/SKILL.md) and the repository's [CI path selection](scripts/ci-scope.sh). Run commands from the workspace root. `make help` lists all targets.

| Change | Commands |
| --- | --- |
| Markdown or rules | `pnpm check:markdown`. Verify changed links and examples. |
| Rust or web | `make check` formats files, runs lint, type checks, tests and boundaries. The Rust part needs WebKitGTK ([apps/dca/README.md](apps/dca/README.md)) |
| A field or choice in a rule form | `pnpm --filter @palladium/web test -u` rewrites `apps/web/tests/fixtures/rules.json`, which `cargo test -p palladium-dca` gives to the engine. Review the difference |
| What a rule renders to or how one is applied | `make test-enforcement` tries every kind of rule against a real kernel in a virtual machine (`KERNEL=<image>` picks one) |
| Packaging | `make deb rpm flatpak appimage` builds into `target/packages` |
| Dependencies | `make audit` checks advisories, licenses and sources against [`deny.toml`](deny.toml); the Security workflow runs it too |

Run `make check` before considering work done. If a check cannot run here, say so instead of skipping it silently.

- For an enforcement change, verify the intended allowed and blocked operations under an ordinary account after reloading the saved policy with the cache.
- For an interface change, check what the window says when kernel state is unknown, the files change during review or a log read fails.
- For an authorization change, check that the prompt and window agree on the action and its target. Verify that the helper rejects a summary that differs from the request.

## Palladium Rules

- The desktop never runs as root. Only `apps/helper` does, through polkit, and it rechecks everything. A request carries a filename, a revision and typed rules, never a path to policy, a command or raw policy text.
- The window asks the machine only through `palladium_host::ask`. The Flatpak gets no permission beyond its window, the network and the service in `apps/host`, which runs as the normal user.
- `packages/domain` does no IO. Every value a rule writes into policy text goes through `rule/literal.rs`.
- A rule the kernel, parser or feature ABI would ignore is refused, not loaded. A new kind of rule needs an entry in `features.rs`, a case in `packages/enforcement`, a form in `apps/web/src/rules` and a row in [docs/coverage.md](docs/coverage.md).
- Titles, effects and impact of a rule come from `packages/domain`. The web app never writes policy text or decides what is allowed.
- An AI reads and proposes. No tool applies a change or confirms high-impact rules, only a person in the window does.
- What was blocked can hold private paths. It is read as the normal user, stays in memory, and no AI tool or log line gets it. Only the question a person sends names one action.
- Palladium never changes boot or service settings. It shows the command.
- Network access stays in `packages/assistant`, and only after a person set a provider up. Keys never go to the web view, logs or files.
- Vendor files and administrator text in `local/` stay byte for byte as they were.
- Before `1.0.0` there is no backward compatibility: no shims or fallbacks, delete old code when it is replaced.
- No em-dashes in docs, comments or commit messages.

## Local Safeguards

- [Claude permissions](.claude/settings.json) govern local commands. Never run `make install`, `make install-helper`, `make uninstall`, `scripts/tests/package.sh`, `scripts/tests/appimage.sh` or `scripts/tests/flatpak.sh` on a person's machine, and do not load AppArmor profiles there.
- Husky runs [staged checks](.husky/pre-commit) and the [push guard](.husky/pre-push). Refresh the cached default after a branch change with `git remote set-head origin --auto`. The [local deletion helper](scripts/delete-merged-branch) requires verified ancestry. Follow [DotMCP shipping](https://github.com/atb00ker/dotmcp/blob/main/development/skills/ship-change/SKILL.md) for rebased changes.
