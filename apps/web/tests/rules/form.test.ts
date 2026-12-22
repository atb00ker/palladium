import { expect, test } from "@rstest/core";
import { buildRule, startValues, visibleFields } from "@web/rules/form";

test("names the first field that is empty", () => {
  expect(buildRule("file", startValues("file")).missing).toBe("Path");
});

test("leaves out optional fields that are empty", () => {
  const values = { ...startValues("network"), access: "block" };
  expect(buildRule("network", values).rule).toEqual({ kind: "network", access: "block" });
});

test("keeps the path when the folder scope changes", () => {
  const values = startValues("children", { ...startValues("folder"), path: "/srv/photos" });
  expect(buildRule("children", values).rule).toEqual({
    kind: "children",
    path: "/srv/photos",
    access: "read",
  });
});

test("a value typed for another action stays out of the rule", () => {
  const values = { ...startValues("dbus"), action: "own", name: "org.example.App", member: "Open" };
  expect(buildRule("dbus", values).rule).not.toHaveProperty("member");
  expect(visibleFields("dbus", values).map((field) => field.name)).not.toContain("member");
});

test.each(["-1", "1.5", "9007199254740993", "many"])("refuses the limit %s", (value) => {
  expect(buildRule("limit", { resource: "nofile", value }).missing).toBe("Highest Value");
});

test("accepts a limit of zero", () => {
  expect(buildRule("limit", { resource: "core", value: "0" }).rule).toEqual({
    kind: "limit",
    resource: "core",
    value: 0,
  });
});
