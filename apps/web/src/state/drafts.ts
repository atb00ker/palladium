import type { Overview, Profile, Rule } from "@web/api";
import { countChanges, findChanges } from "@web/rules/changes";

/** Pending rules, with the revision of the profile they were made for. */
export type Draft = { revision: string; rules: Rule[] };

/** Pending rules by profile filename. */
export type Drafts = Record<string, Draft>;

/** Keeps a draft only while it differs from what is saved. */
export function updateDraft(drafts: Drafts, profile: Profile, rules: Rule[]): Drafts {
  const { [profile.filename]: current, ...others } = drafts;
  if (countChanges(findChanges(profile.rules, rules)) === 0) {
    return others;
  }
  return {
    ...others,
    [profile.filename]: { revision: current?.revision ?? profile.revision, rules },
  };
}

export function removeDraft(drafts: Drafts, filename: string): Drafts {
  const { [filename]: _, ...others } = drafts;
  return others;
}

/** Someone else changed the profile after the draft was started. */
export function isStale(profile: Profile, draft: Draft | undefined): boolean {
  return draft !== undefined && draft.revision !== profile.revision;
}

export function replaceProfile(overview: Overview, profile: Profile): Overview {
  return {
    ...overview,
    profiles: overview.profiles.map((item) =>
      item.filename === profile.filename ? profile : item
    ),
  };
}
