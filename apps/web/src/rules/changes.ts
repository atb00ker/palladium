import type { Rule, StoredSet } from "@web/api";

/** Equal for rules that say the same, whatever the order of their fields. */
export function ruleKey(rule: Rule): string {
  return JSON.stringify(
    Object.entries(rule).sort(([first], [second]) => (first < second ? -1 : 1))
  );
}

/** The rules of `rules` that `others` does not have. */
export function missingRules(rules: Rule[], others: Rule[]): Rule[] {
  const known = new Set(others.map(ruleKey));
  return rules.filter((rule) => !known.has(ruleKey(rule)));
}

export type Changes = { added: Rule[]; removed: Rule[] };

export function findChanges(saved: Rule[], draft: Rule[]): Changes {
  return { added: missingRules(draft, saved), removed: missingRules(saved, draft) };
}

export function countChanges({ added, removed }: Changes): number {
  return added.length + removed.length;
}

/** Versions shown for all named rule sets in the proposed profile. */
export function selectedSetRevisions(rules: Rule[], sets: StoredSet[]): Record<string, string> {
  const names = new Set(rules.filter(({ kind }) => kind === "set").map(({ name }) => name));
  return Object.fromEntries(
    sets.filter(({ name }) => names.has(name)).map(({ name, revision }) => [name, revision])
  );
}

export function ruleSetFor(rule: Rule, sets: StoredSet[]): StoredSet | undefined {
  return rule.kind === "set" ? sets.find(({ name }) => name === rule.name) : undefined;
}

export function impactReviewKey(rules: Rule[], sets: StoredSet[] = []): string {
  return JSON.stringify(
    rules.map((rule) => [ruleKey(rule), ruleSetFor(rule, sets)?.revision]).sort()
  );
}

export function isRestriction(rule: Rule): boolean {
  return (
    rule.access === "block" ||
    rule.access === "readonly" ||
    rule.transition === "block" ||
    rule.kind === "limit"
  );
}
