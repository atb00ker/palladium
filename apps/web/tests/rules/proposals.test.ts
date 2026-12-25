import { expect, test } from "@rstest/core";
import { confirmChange } from "@web/rules/proposals";

test("only a person's answer accepts high-impact rules", () => {
  const edit = {
    filename: "a",
    revision: "1",
    rules: [],
    set_revisions: {},
    accept_high_impact: true,
  };
  expect(confirmChange({ edit }, false)).toEqual({ edit: { ...edit, accept_high_impact: false } });
  expect(confirmChange({ edit }, true)).toEqual({ edit });
});

test("a removal goes out as it was shown", () => {
  const change = { remove: { filename: "a", revision: "1" } };
  expect(confirmChange(change, true)).toEqual(change);
});
