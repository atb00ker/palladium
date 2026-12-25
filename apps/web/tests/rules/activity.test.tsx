import { expect, test } from "@rstest/core";
import { EnforceLogWarning } from "@web/components/Limits/SwitchDialog";
import { renderToStaticMarkup } from "react-dom/server";
import { MemoryRouter } from "react-router-dom";

test("enforcement warns when the audit history could not be read", () => {
  const view = renderToStaticMarkup(
    <MemoryRouter>
      <EnforceLogWarning
        activity={{ blocked: null, log_problem: "journal_unavailable", restart: [] }}
        onClose={() => undefined}
      />
    </MemoryRouter>
  );
  expect(view).toContain("Audit history is incomplete.");
  expect(view).toContain("Turning limits on may block unlisted actions.");
  expect(view).toContain('href="/blocked"');
});

test("an empty readable journal is different from missing history", () => {
  const view = renderToStaticMarkup(
    <EnforceLogWarning
      activity={{ blocked: [], log_problem: null, restart: [] }}
      onClose={() => undefined}
    />
  );
  expect(view).toBe("");
});
