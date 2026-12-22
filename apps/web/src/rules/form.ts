import type { Rule } from "@web/api";
import { FIELDS, type Field, type Values } from "@web/rules/fields";

export function visibleFields(kind: string, values: Values): Field[] {
  return (FIELDS[kind] ?? []).filter((field) => field.when?.(values) ?? true);
}

/** What a new rule starts with in an app that is allowed everything: only a block changes it. */
export const BLOCKING: Values = { access: "block", transition: "block" };

/** Fills in what `kind` needs and keeps the values it shares with the previous kind. */
export function startValues(kind: string, previous: Values = {}): Values {
  const values = { ...previous };
  for (const field of FIELDS[kind] ?? []) {
    const current = values[field.name];
    if (field.type === "check") {
      values[field.name] = current === true;
    } else if (field.type === "select") {
      const isKnown = field.options.some((option) => option.value === current);
      values[field.name] = isKnown && current ? current : (field.options[0]?.value ?? "");
    } else {
      values[field.name] = typeof current === "string" ? current : "";
    }
  }
  return values;
}

export function ruleValues(rule: Rule): Values {
  const { kind, ...fields } = rule;
  const values = Object.entries(fields).map(([name, value]) => [
    name,
    typeof value === "number" ? String(value) : value,
  ]);
  return startValues(kind, Object.fromEntries(values));
}

/** The rule a form describes, or the label of the first field that still needs a value. */
export function buildRule(
  kind: string,
  values: Values
): { rule: Rule; missing: null } | { rule: null; missing: string } {
  const rule: Rule = { kind };
  for (const field of visibleFields(kind, values)) {
    const value = values[field.name] ?? "";
    if (value === "" || value === false) {
      if (field.isOptional) continue;
      return { rule: null, missing: field.label };
    }
    if (field.type === "number") {
      const count = Number(value);
      if (!Number.isSafeInteger(count) || count < 0) {
        return { rule: null, missing: field.label };
      }
      rule[field.name] = count;
    } else {
      rule[field.name] = value;
    }
  }
  return { rule, missing: null };
}
