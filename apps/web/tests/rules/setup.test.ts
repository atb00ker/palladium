import { expect, test } from "@rstest/core";
import { setupSteps } from "@web/rules/setup";

test("a missing step names the command of the distribution", () => {
  const checks = [
    { step: "tools", is_done: false },
    { step: "service", is_done: true },
  ] as const;
  const command = (family: "arch" | "other") =>
    setupSteps({ checks: [...checks], family, has_selinux: false })[0]?.command;
  expect(command("arch")).toBe("sudo pacman -S apparmor");
  expect(command("other")).toBeNull();
});

test("Setup explains why an incompatible helper cannot authorize", () => {
  const helper_problem = "Install the helper that matches this app.";
  const [helper] = setupSteps({
    checks: [{ step: "helper", is_done: false }],
    family: "debian",
    has_selinux: false,
    helper_problem,
  });
  expect(helper?.text).toBe(helper_problem);
  expect(helper?.is_done).toBe(false);
});
