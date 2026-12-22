import { expect, test } from "@rstest/core";
import { CHOICES } from "@web/rules/choices";
import { LESSONS } from "@web/rules/lessons";
import { PRACTICE, protectApps, releaseApp } from "@web/rules/practice";

test("every permission can be explained", () => {
  expect(Object.keys(LESSONS).sort()).toEqual(CHOICES.map((choice) => choice.label).sort());
});

test("an app added in practice can be taken out again", () => {
  const [first] = PRACTICE.applications.unprotected;
  if (!first) throw new Error("Practice Mode needs an app to add");
  const added = protectApps(PRACTICE, [first.path], [{ kind: "set", name: "Default Rules" }]);
  const profile = added.profiles.find((item) => item.app === first.path);
  if (!profile) throw new Error("the app was not added");
  expect(added.applications.subjects[profile.filename]?.name).toBe(first.name);
  expect(added.applications.unprotected).not.toContainEqual(first);
  expect(releaseApp(added, profile).applications.unprotected).toContainEqual(first);
});
