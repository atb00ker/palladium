import type { Blocked, Fix, Overview, Rule } from "@web/api";
import { missingRules, ruleKey } from "@web/rules/changes";
import { profileTitle } from "@web/rules/names";

export type BlockedGroup = {
  key: string;
  title: string;
  /** Missing when Palladium has no page for the app. */
  filename: string | null;
  items: Blocked[];
};

/** The attempts by app, in the order they come in. */
export function groupBlocked(overview: Overview, items: Blocked[]): BlockedGroup[] {
  const groups = new Map<string, BlockedGroup>();
  for (const item of items) {
    const profile = overview.profiles.find(({ filename }) => filename === item.filename);
    const key = profile?.filename ?? item.profile;
    const group = groups.get(key) ?? {
      key,
      title: profile ? profileTitle(overview, profile) : item.program || item.profile,
      filename: profile?.filename ?? null,
      items: [],
    };
    group.items.push(item);
    groups.set(key, group);
  }
  return [...groups.values()];
}

export function withFix(rules: Rule[], fix: Fix): Rule[] {
  const removed = new Set(fix.remove.map(({ rule }) => ruleKey(rule)));
  const kept = rules.filter((rule) => !removed.has(ruleKey(rule)));
  const added = fix.add.map(({ rule }) => rule);
  return [...kept, ...missingRules(added, kept)];
}

const TIME = new Intl.RelativeTimeFormat("en", { numeric: "auto" });

export function timeAgo(time: number, now: number): string {
  const minutes = Math.max(0, Math.floor((now - time) / 60_000));
  if (minutes < 1) return "just now";
  return minutes < 60
    ? TIME.format(-minutes, "minute")
    : TIME.format(-Math.floor(minutes / 60), "hour");
}
