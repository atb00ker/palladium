import { expect, test } from "@rstest/core";
import { LimitsNotice } from "@web/components/Limits/LimitsNotice";
import { SetProblems } from "@web/components/Sets/SetProblems";
import { PRACTICE } from "@web/rules/practice";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";

test("an unreadable live profile state shows uncertainty about enforcement", () => {
  const view = renderToStaticMarkup(<LimitsNotice status="unknown" />);
  expect(view).toContain("Limits Could Not Be Confirmed");
  expect(view).not.toContain("The Rules Are Not Active");
});

test("an affected app shows a warning and a recovery route when its rule set is missing", () => {
  const overview = {
    ...PRACTICE,
    set_problems: [
      {
        filename: "private-files",
        name: "Private Files",
        missing: true,
        reason: "The rule set file is missing.",
        profiles: ["affected"],
      },
    ],
  };
  const view = renderToStaticMarkup(
    <MemoryRouter>
      <SetProblems overview={overview} filename="affected" />
    </MemoryRouter>
  );
  expect(view).toContain("Private Files Is Missing");
  expect(view).toContain("AppArmor can fail to load the affected profiles");
  expect(view).toContain("/rule-sets/private-files?restore=1");
  expect(renderToStaticMarkup(<SetProblems overview={overview} filename="unaffected" />)).toBe("");
});
