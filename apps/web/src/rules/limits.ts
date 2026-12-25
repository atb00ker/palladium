import type { Mode, Profile, Status, Switch } from "@web/api";

export const STATUS_LABELS: Record<Status, string> = {
  on: "Enforce Mode",
  watching: "Watching",
  off: "Limits Off",
  inactive: "Not Active",
  unknown: "Unknown",
};

export const STATUS_OF: Record<Mode, Status> = { enforce: "on", watch: "watching", off: "off" };

export const MODES: { mode: Mode; label: string; hint: string }[] = [
  {
    mode: "enforce",
    label: "Enforce",
    hint: "Block actions the rules do not allow.",
  },
  {
    mode: "watch",
    label: "Watch Only",
    hint: "AppArmor records access the rules do not allow. Explicit blocks can still apply.",
  },
  {
    mode: "off",
    label: "Off",
    hint: "The rules are kept, but the application does not follow them.",
  },
];

/** The person confirmed the switch before this is sent. */
export function switchRequest({ filename, revision }: Profile, mode: Mode): Switch {
  return { filename, revision, mode, accept_high_impact: mode !== "enforce" };
}
