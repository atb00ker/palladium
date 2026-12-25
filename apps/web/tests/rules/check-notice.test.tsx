import { expect, test } from "@rstest/core";
import { CheckNotice, editOutcome, switchOutcome } from "@web/components/Rules/CheckNotice";
import { visiblePath } from "@web/rules/names";
import { renderToStaticMarkup } from "react-dom/server";

const renderPassed = (outcome: string) =>
  renderToStaticMarkup(
    <CheckNotice check={{ state: "passed" }} outcome={outcome} onRetry={() => undefined} />
  );

test("parser success describes the selected AppArmor mode", () => {
  expect(renderPassed(switchOutcome("enforce"))).toContain("Restart any running copies");
  expect(renderPassed(switchOutcome("watch"))).toContain("Explicit blocks can still apply");
  expect(renderPassed(switchOutcome("off"))).toContain("AppArmor unloads the profile");
  expect(renderPassed(editOutcome("off"))).toContain("saved for when you turn limits on again");
  expect(renderPassed(editOutcome("on"))).toContain("reloads the updated profile");
});

test("paths display invisible characters without changing their identity", () => {
  const raw = "/srv/a\u2028b\u2029c\u3164d";
  expect(visiblePath(raw)).toBe("/srv/a[U+2028]b[U+2029]c[U+3164]d");
  expect(raw).toContain("\u2028");
});
