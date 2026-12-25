import { expect, test } from "@rstest/core";
import type { Rule } from "@web/api";
import { CHOICES } from "@web/rules/choices";
import { FIELDS, type Values } from "@web/rules/fields";
import { buildRule, ruleValues, startValues, visibleFields } from "@web/rules/form";

/** A valid value for each field a person types into. */
const TYPED: Record<string, string> = {
  path: "/srv/example",
  source: "/srv/source",
  target: "/srv/target",
  filesystem: "tmpfs",
  name: "org.example.Service",
  interface: "org.example.Interface",
  member: "Example",
  profile: "example",
  peer: "unconfined",
  value: "99",
};

function fill(kind: string, chosen: Values): Rule {
  let values = startValues(kind, chosen);
  for (const field of visibleFields(kind, values)) {
    if (field.type === "check") values = { ...values, [field.name]: true };
    else if (field.type === "set") values = { ...values, [field.name]: "Default Rules" };
    else if (field.type !== "select") values = { ...values, [field.name]: TYPED[field.name] ?? "" };
  }
  const { rule, missing } = buildRule(kind, values);
  if (!rule) throw new Error(`${kind} needs ${missing}`);
  return rule;
}

/** One rule for each option of each choice, as the forms write them. */
function everyRule(): Rule[] {
  return Object.entries(FIELDS).flatMap(([kind, fields]) => {
    const selects = fields.filter((field) => field.type === "select");
    return selects.length === 0
      ? [fill(kind, {})]
      : selects.flatMap((field) =>
          field.options.map((option) => fill(kind, { [field.name]: option.value }))
        );
  });
}

// `apps/dca/tests/rules.rs` gives the same file to the engine.
test("the forms write the rules the engine is tested with", async () => {
  const categories = CHOICES.flatMap((choice) => choice.category ?? []);
  const content = `${JSON.stringify({ categories, rules: everyRule() }, null, 2)}\n`;
  await expect(content).toMatchFileSnapshot("../fixtures/rules.json");
});

test("every kind of rule has one entry in Add Rule", () => {
  const kinds = CHOICES.flatMap((choice) => choice.kinds.map((option) => option.value));
  expect(kinds.sort()).toEqual(Object.keys(FIELDS).sort());
});

test("opening a rule and saving it changes nothing", () => {
  for (const rule of everyRule()) {
    expect(buildRule(rule.kind, ruleValues(rule)).rule).toEqual(rule);
  }
});
