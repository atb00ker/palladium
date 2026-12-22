// Dependency boundaries between workspace crates, checked by `pnpm boundaries`
// (scripts/boundaries.mjs). Cargo already limits a crate to what its Cargo.toml lists; these
// rules stop the wrong entries from being added there.
//
// `from` is a crate name; `to` lists crates it must not depend on directly (normal or build
// dependencies; dev-dependencies are only compiled for tests and are not checked).

const DESKTOP = ["palladium-dap", "tauri", "tauri-plugin-dialog"];
const NETWORK = ["axum", "hyper", "reqwest", "ureq"];

/** @type {{ forbidden: { name: string, severity: "error" | "warn", comment: string, from: string, to: string[] }[] }} */
export default {
  forbidden: [
    {
      name: "domain-no-io",
      severity: "error",
      comment: "packages/domain does no IO and knows nothing of the machine it runs on",
      from: "palladium-domain",
      to: ["palladium-native", "rustix", "tempfile", ...DESKTOP, ...NETWORK],
    },
    {
      name: "native-no-desktop",
      severity: "error",
      comment: "packages/native is part of the root helper, so no window code may reach it",
      from: "palladium-native",
      to: [...DESKTOP, ...NETWORK],
    },
    {
      name: "helper-no-desktop",
      severity: "error",
      comment: "apps/helper runs as root: no window or network code",
      from: "palladium-helper",
      to: [...DESKTOP, ...NETWORK],
    },
    {
      name: "desktop-local-only",
      severity: "error",
      comment: "The desktop changes this machine only and never talks to a network",
      from: "palladium-dap",
      to: NETWORK,
    },
  ],
};
