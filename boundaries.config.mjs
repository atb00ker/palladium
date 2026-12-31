// Dependency boundaries between workspace crates, checked by `pnpm boundaries`
// (scripts/boundaries.mjs). Cargo already limits a crate to what its Cargo.toml lists; these
// rules stop the wrong entries from being added there.
//
// `from` is a crate name; `to` lists crates it must not depend on directly (normal or build
// dependencies; dev-dependencies are only compiled for tests and are not checked).
// `only` lists everything a crate may depend on, so a new dependency fails until it is approved.

const DESKTOP = ["palladium-dca", "tauri", "tauri-plugin-dialog"];
const BUS = ["palladium-host", "zbus"];
const NETWORK = ["axum", "hyper", "keyring", "reqwest", "ureq"];

/** @type {{ forbidden: { name: string, severity: "error" | "warn", comment: string, from: string, to?: string[], only?: string[] }[] }} */
export default {
  forbidden: [
    {
      name: "firewall-domain-no-io",
      severity: "error",
      comment: "The shared firewall rules and packet decoding perform no IO",
      from: "palladium-firewall",
      only: ["serde", "serde_json", "thiserror"],
    },
    {
      name: "firewall-guard-approved-only",
      severity: "error",
      comment: "The Linux cgroup adapter has no runtime, service or network client",
      from: "palladium-firewall-guard",
      only: ["palladium-firewall", "rustix", "serde_json", "sha2", "thiserror"],
    },
    {
      name: "firewall-oci-approved-only",
      severity: "error",
      comment:
        "The OCI verifier reads process state without runtime, network or launch dependencies",
      from: "palladium-firewall-oci",
      only: ["rustix", "serde_json", "thiserror"],
    },
    {
      name: "firewall-rootful-approved-only",
      severity: "error",
      comment: "The dedicated rootful runtime checks placement outside the service and inventory",
      from: "palladium-rootful",
      only: [
        "palladium-firewall",
        "palladium-firewall-guard",
        "palladium-firewall-oci",
        "rustix",
        "serde",
        "serde_json",
        "sha2",
        "thiserror",
      ],
    },
    {
      name: "firewall-web-adapter-only",
      severity: "error",
      comment:
        "The optional web service can reach the typed local firewall contract, never its implementation",
      from: "palladium-firewall-web",
      only: [
        "palladium-firewall",
        "http-body-util",
        "hyper",
        "hyper-util",
        "nix",
        "rustix",
        "serde",
        "serde_json",
        "sha2",
        "subtle",
        "tempfile",
        "tokio",
        "tokio-rustls",
      ],
    },
    {
      name: "firewall-inventory-adapter-approved-only",
      severity: "error",
      comment:
        "Inventory reads local runtime metadata through Unix sockets outside the firewall service",
      from: "palladium-firewall-inventory",
      only: [
        "http-body-util",
        "hyper",
        "hyper-util",
        "rustix",
        "serde",
        "serde_json",
        "sha2",
        "tokio",
      ],
    },
    {
      name: "firewall-inventory-approved-only",
      severity: "error",
      comment: "Inventory reports local observations and shares the pure repository key parser",
      from: "palladium-inventory",
      only: [
        "palladium-firewall",
        "palladium-firewall-inventory",
        "rustix",
        "serde",
        "serde_json",
        "tokio",
      ],
    },
    {
      name: "firewall-rootless-approved-only",
      severity: "error",
      comment: "Rootless OCI admission is outside the firewall service and inventory",
      from: "palladium-rootless",
      only: [
        "palladium-firewall-inventory",
        "http-body-util",
        "hyper",
        "hyper-util",
        "tokio",
        "palladium-firewall",
        "palladium-firewall-guard",
        "palladium-firewall-oci",
        "rustix",
        "serde",
        "serde_json",
        "sha2",
        "thiserror",
      ],
    },
    {
      name: "firewall-service-approved-only",
      severity: "error",
      comment: "The privileged firewall service may reach platform adapters and local storage",
      from: "palladium-firewalld",
      only: [
        "palladium-firewall",
        "palladium-firewall-windows",
        "palladium-firewall-windows-control",
        "nix",
        "rusqlite",
        "serde",
        "serde_json",
        "tempfile",
        "tracing",
        "tracing-subscriber",
      ],
    },
    {
      name: "firewall-windows-approved-only",
      severity: "error",
      comment: "The WFP adapter uses Windows APIs and the shared firewall model",
      from: "palladium-firewall-windows",
      only: ["palladium-firewall", "windows"],
    },
    {
      name: "firewall-windows-control-approved-only",
      severity: "error",
      comment: "The Windows control adapter uses the shared contract and Windows APIs",
      from: "palladium-firewall-windows-control",
      only: ["palladium-firewall", "serde", "serde_json", "windows-sys"],
    },
    {
      name: "domain-approved-only",
      severity: "error",
      comment:
        "packages/domain may depend on these crates only. Put IO, frameworks and SDKs behind a port in an adapter crate; only the owner approves a new one (the architecture guidance)",
      from: "palladium-domain",
      only: ["regex", "serde", "serde_json", "sha2", "thiserror", "unicode-properties"],
    },
    {
      name: "domain-no-io",
      severity: "error",
      comment: "packages/domain does no IO and knows nothing of the machine it runs on",
      from: "palladium-domain",
      to: ["palladium-native", "rustix", "tempfile", ...BUS, ...DESKTOP, ...NETWORK],
    },
    {
      name: "native-no-desktop",
      severity: "error",
      comment: "packages/native is part of the root helper, so no window code may reach it",
      from: "palladium-native",
      to: ["palladium-assistant", "palladium-tools", ...BUS, ...DESKTOP, ...NETWORK],
    },
    {
      name: "helper-no-desktop",
      severity: "error",
      comment: "apps/helper runs as root: no window, bus or network code",
      from: "palladium-helper",
      to: ["palladium-assistant", "palladium-tools", ...BUS, ...DESKTOP, ...NETWORK],
    },
    {
      name: "tools-no-network",
      severity: "error",
      comment: "packages/tools serves MCP on standard input and output only",
      from: "palladium-tools",
      to: ["palladium-assistant", ...DESKTOP, ...NETWORK],
    },
    {
      name: "host-no-desktop",
      severity: "error",
      comment: "packages/host also runs outside the sandbox, where it needs no window or network",
      from: "palladium-host",
      to: ["palladium-assistant", ...DESKTOP, ...NETWORK],
    },
    {
      name: "network-in-assistant-only",
      severity: "error",
      comment: "Only packages/assistant talks to a network, with the provider a person set up",
      from: "palladium-dca",
      to: NETWORK,
    },
    {
      name: "desktop-no-windows-enforcement",
      severity: "error",
      comment: "The Windows desktop reaches the firewall through its authenticated control adapter",
      from: "palladium-dca",
      to: ["palladium-firewall-windows"],
    },
  ],
};
