import { expect, rs, test } from "@rstest/core";
import { FirewallStatus } from "@web/components/Firewall/FirewallStatus";
import { type FirewallSnapshot, useFirewall } from "@web/state/FirewallProvider";
import { renderToStaticMarkup } from "react-dom/server";

rs.mock("@web/state/FirewallProvider", () => ({ useFirewall: rs.fn() }));

const status = {
  kind: "available",
  on: true,
  enforcing: true,
  policy_version: 2,
  saved_policy_version: 2,
  pending: 25,
  pending_revision: "current-review",
} as const;
const owned: FirewallSnapshot = {
  status,
  rules: [],
  activity: null,
  desktop_trial: { session: "test-session", revision: status.pending_revision },
};

function render(snapshot: FirewallSnapshot | null, problem: string | null = null) {
  rs.mocked(useFirewall).mockReturnValue({
    snapshot,
    problem,
    isBusy: false,
    isPractice: false,
    refresh: async () => {},
    change: async () => false,
    update: async () => null,
    readActivity: async () => null,
  });
  return renderToStaticMarkup(<FirewallStatus pendingNoticeOnly />);
}

test("Containers shows the owned application trial as a read-only notice", () => {
  const html = render(owned);
  expect(html).toContain('role="status"');
  expect(html).toContain("Review the pending rule change in Applications before it rolls back.");
  expect(html).not.toContain("button");
  expect(html).not.toContain("test-session");
});

test("Containers clears the trial notice when status or ownership no longer matches", () => {
  expect(render(null)).toBe("");
  expect(render(owned, "Service offline")).toBe("");
  expect(render({ ...owned, status: { kind: "permission" } })).toBe("");
  expect(render({ ...owned, desktop_trial: undefined })).toBe("");
  expect(render({ ...owned, status: { ...status, pending: undefined } })).toBe("");
  expect(render({ ...owned, status: { ...status, pending_revision: "another-review" } })).toBe("");
  expect(render({ ...owned, status: { ...status, saved_policy_version: 1 } })).toBe("");
});
