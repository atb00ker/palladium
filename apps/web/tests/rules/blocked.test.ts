import { expect, test } from "@rstest/core";
import type { Blocked, Rule } from "@web/api";
import { groupBlocked, timeAgo, withFix } from "@web/rules/blocked";
import { PRACTICE, practiceActivity, switchLimits } from "@web/rules/practice";

function first(items: Blocked[] | null): Blocked {
  const item = items?.[0];
  if (!item) throw new Error("Practice Mode has an example");
  return item;
}

test("a fix replaces what it makes needless and keeps the rest", () => {
  const item = first(practiceActivity(PRACTICE).blocked);
  const profile = PRACTICE.profiles.find(({ filename }) => filename === item.filename);
  const fix = item.fixes[0];
  if (!profile || !fix) throw new Error("the example has a fix");

  const rules = withFix(profile.rules, fix);
  expect(rules).toHaveLength(profile.rules.length);
  expect(rules).toContainEqual({ kind: "folder", path: "/home/example/Pictures", access: "write" });
  expect(withFix(rules, fix)).toEqual(rules);

  const solved = {
    ...PRACTICE,
    profiles: PRACTICE.profiles.map((other) => (other === profile ? { ...profile, rules } : other)),
  };
  const titles = practiceActivity(solved).blocked?.map(({ title }) => title);
  expect(titles).not.toContain(item.title);
  expect(titles).toHaveLength(2);
});

test("attempts are grouped by app, also without a file", () => {
  const item = first(practiceActivity(PRACTICE).blocked);
  const unknown = { ...item, filename: null, profile: "/opt/tool", program: "tool" };
  const groups = groupBlocked(PRACTICE, [item, unknown, { ...item, title: "open /srv/a" }]);
  expect(groups.map(({ title, filename, items }) => [title, filename, items.length])).toEqual([
    ["Photo Viewer", item.filename, 2],
    ["tool", null, 1],
  ]);
});

test("times are told from now", () => {
  const minute = 60_000;
  expect(timeAgo(0, 30_000)).toBe("just now");
  expect(timeAgo(minute, 0)).toBe("just now");
  expect(timeAgo(0, minute)).toBe("1 minute ago");
  expect(timeAgo(0, 150 * minute)).toBe("2 hours ago");
});

test("switching keeps the rules", () => {
  const profile = PRACTICE.profiles[0];
  if (!profile) throw new Error("Practice Mode has an app");
  const rules: Rule[] = profile.rules;
  const switched = switchLimits(PRACTICE, profile, "off").profiles[0];
  expect(switched).toMatchObject({ status: "off", rules });
});
