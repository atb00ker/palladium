import { expect, test } from "@rstest/core";
import type { Rule } from "@web/api";
import { SetReviewDetails } from "@web/components/Sets/SetReview";
import { impactReviewKey } from "@web/rules/changes";
import { renderToStaticMarkup } from "react-dom/server";

test("review shows a removed block and both apps that follow the set", () => {
  const block = { kind: "file", path: "/srv/report", access: "block" };
  const view = renderToStaticMarkup(
    <SetReviewDetails
      saved={[block]}
      rules={[]}
      previous={[
        { title: "Block the report", effect: "The report stays closed.", impact: "standard" },
      ]}
      reviews={[]}
      users={["Notes", "Ledger"]}
    />
  );
  expect(view).toContain("Removed");
  expect(view).toContain("May Restore Access");
  expect(view).toContain("Block the report");
  expect(view).toContain("Notes, Ledger");
});

test("a second high-impact rule changes what the confirmation covers", () => {
  const first: Rule = { kind: "abstraction", name: "base" };
  const second: Rule = { kind: "abstraction", name: "dns" };
  const accepted = impactReviewKey([first]);
  expect(impactReviewKey([first, second])).not.toBe(accepted);
  expect(impactReviewKey([first, second])).toBe(impactReviewKey([second, first]));
});
