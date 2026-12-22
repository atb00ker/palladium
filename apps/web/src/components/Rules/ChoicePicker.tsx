import type { Coverage } from "@web/api";
import { InfoButton } from "@web/components/Learn/InfoButton";
import { CHOICES, type Choice, GROUPS } from "@web/rules/choices";
import type { FC } from "react";

type ChoicePickerProps = {
  coverage: Coverage[] | null;
  /** Whether there is a rule set to pick. Nothing inside a rule set, which cannot hold another. */
  hasSets: boolean | null;
  onPick: (choice: Choice) => void;
};

/** Every kind of rule. Those the running kernel would ignore cannot be picked. */
export const ChoicePicker: FC<ChoicePickerProps> = ({ coverage, hasSets, onPick }) => {
  const isUnsupported = (choice: Choice) =>
    coverage?.some((item) => item.category === choice.category && !item.is_supported) ?? false;

  const isWithoutSets = (choice: Choice) => choice.label === "Rule Set" && !hasSets;
  const choices = CHOICES.filter((choice) => hasSets !== null || choice.label !== "Rule Set");

  return GROUPS.map((group) => (
    <section key={group} aria-label={group}>
      <h3 className="mb-2 font-medium text-sm">{group}</h3>
      <ul className="grid gap-2 sm:grid-cols-2">
        {choices
          .filter((choice) => choice.group === group)
          .map((choice) => (
            <li key={choice.label} className="relative">
              <button
                type="button"
                className="flex h-full w-full items-start gap-3 rounded-lg border border-line p-3 pr-11 text-left hover:border-blue-400 hover:bg-blue-50 focus-visible:outline-2 focus-visible:outline-blue-500 disabled:pointer-events-none disabled:opacity-60 dark:hover:bg-slate-700/60"
                disabled={isUnsupported(choice) || isWithoutSets(choice)}
                onClick={() => onPick(choice)}
              >
                <choice.icon
                  aria-hidden
                  className="mt-0.5 size-4 shrink-0 text-blue-600 dark:text-blue-400"
                />
                <span>
                  <span className="block font-medium text-sm">{choice.label}</span>
                  <span className="hint block">
                    {isUnsupported(choice)
                      ? "Your system cannot enforce this yet."
                      : isWithoutSets(choice)
                        ? "Create one under Rule Sets first."
                        : choice.description}
                  </span>
                </span>
              </button>
              <InfoButton topic={choice.label} className="absolute top-1.5 right-1.5" />
            </li>
          ))}
      </ul>
    </section>
  ));
};
