import { expect, test } from "@rstest/core";
import { PRACTICE } from "@web/rules/practice";
import { applicationIdentity } from "@web/state/AppGroups";

test("group and appearance follow the same program across policy changes", () => {
  const profile = PRACTICE.profiles[0];
  const before = applicationIdentity(profile);
  expect(applicationIdentity({ ...profile, revision: "next", rules: [], status: "watching" })).toBe(
    before
  );
  expect(applicationIdentity({ ...profile, app: "/opt/other" })).not.toBe(before);
  expect(applicationIdentity({ ...profile, name: "other" })).not.toBe(before);
  expect(applicationIdentity({ ...profile, filename: "other" })).not.toBe(before);
});

test("reordering declarations preserves preferences while replacing a label or attachment resets them", () => {
  const first = {
    label: "editor",
    attachments: ["/opt/editor/*", "/bin/editor"],
    status: "on" as const,
    text: "",
  };
  const second = { ...first, label: "viewer", attachments: ["/bin/viewer"] };
  const profile = { ...PRACTICE.profiles[0], app: null, declarations: [first, second] };
  const key = applicationIdentity(profile);
  expect(
    applicationIdentity({
      ...profile,
      declarations: [
        second,
        { ...first, text: "new rules", attachments: [...first.attachments].reverse() },
      ],
    })
  ).toBe(key);
  expect(
    applicationIdentity({ ...profile, declarations: [first, { ...second, label: "unrelated" }] })
  ).not.toBe(key);
  expect(
    applicationIdentity({
      ...profile,
      declarations: [first, { ...second, attachments: ["/opt/other"] }],
    })
  ).not.toBe(key);
});
