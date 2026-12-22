import { expect, test } from "@rstest/core";
import type { Profile, Rule } from "@web/api";
import { isStale, updateDraft } from "@web/state/drafts";

const READ: Rule = { kind: "file", path: "/srv/one", access: "read" };
const BLOCK: Rule = { kind: "network", access: "block" };

const PROFILE: Profile = {
  filename: "usr.bin.example",
  name: "example",
  rules: [READ],
  revision: "first",
  problem: null,
  existing: [],
  sources: "",
  app: null,
  status: "on",
};

test("undoing every change removes the draft", () => {
  const drafts = updateDraft({}, PROFILE, [READ, BLOCK]);
  expect(drafts[PROFILE.filename]?.rules).toEqual([READ, BLOCK]);
  const sameRule: Rule = { access: "read", path: "/srv/one", kind: "file" };
  expect(updateDraft(drafts, PROFILE, [sameRule])).toEqual({});
});

test("a draft keeps the revision it started from", () => {
  const drafts = updateDraft({}, PROFILE, [READ, BLOCK]);
  const changed = { ...PROFILE, revision: "second" };
  const later = updateDraft(drafts, changed, [BLOCK]);
  expect(later[PROFILE.filename]?.revision).toBe("first");
  expect(isStale(changed, later[PROFILE.filename])).toBe(true);
  expect(isStale(PROFILE, later[PROFILE.filename])).toBe(false);
});
