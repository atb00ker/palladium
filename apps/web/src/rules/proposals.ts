import type { Change } from "@web/api";

/** The change with a person's answer about its high-impact rules. */
export function confirmChange(change: Change, isAccepted: boolean): Change {
  const answer = { accept_high_impact: isAccepted };
  if ("edit" in change) return { edit: { ...change.edit, ...answer } };
  if ("add" in change) return { add: { ...change.add, ...answer } };
  if ("save_set" in change) return { save_set: { ...change.save_set, ...answer } };
  return change;
}
