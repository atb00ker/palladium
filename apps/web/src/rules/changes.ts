import type { Rule } from "@web/api";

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
