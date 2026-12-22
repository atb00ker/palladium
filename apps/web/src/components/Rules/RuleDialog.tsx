import { api, failureText, type Overview, type Rule } from "@web/api";
import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Notice } from "@web/components/Layout/Notice";
import { InfoButton } from "@web/components/Learn/InfoButton";
import { ChoicePicker } from "@web/components/Rules/ChoicePicker";
import { KindField } from "@web/components/Rules/KindField";
import { RuleEffect } from "@web/components/Rules/RuleEffect";
import { RuleField } from "@web/components/Rules/RuleField";
import { type Choice, findChoice } from "@web/rules/choices";
import type { Field, Values } from "@web/rules/fields";
import { BLOCKING, buildRule, ruleValues, startValues, visibleFields } from "@web/rules/form";
import { usePreview } from "@web/state/usePreview";
import { type FC, type SyntheticEvent, useId, useState } from "react";

type RuleDialogProps = {
  overview: Overview;
  /** The rule to change, or nothing to add one. */
  original: Rule | null;
  /** The other rules of the profile. */
  others: Rule[];
  /** Whether everything is allowed without rules, so a new rule starts as a block. */
  isOpen: boolean;
  /** Whether the rules belong to a rule set, which cannot hold another. */
  isSet?: boolean;
  onSave: (rule: Rule) => void;
  onClose: () => void;
};

export const RuleDialog: FC<RuleDialogProps> = ({
  overview,
  original,
  others,
  isOpen,
  isSet = false,
  onSave,
  onClose,
}) => {
  const [choice, setChoice] = useState(original ? (findChoice(original.kind) ?? null) : null);
  const [kind, setKind] = useState(original?.kind ?? "");
  const [values, setValues] = useState(() => firstValues(original, isOpen));
  const [problem, setProblem] = useState<string | null>(null);
  const formId = useId();

  const { rule, missing } = buildRule(kind, values);
  const { preview, problem: refusal } = usePreview(rule && [rule]);
  const review = preview?.rules[0];

  const changeKind = (next: string) => {
    setKind(next);
    setValues((current) => startValues(next, current));
    setProblem(null);
  };

  const pick = (picked: Choice) => {
    setChoice(picked);
    changeKind(picked.kinds[0].value);
  };

  const save = async (event: SyntheticEvent) => {
    event.preventDefault();
    if (!rule) {
      setProblem(`Fill in ${missing}.`);
      return;
    }
    try {
      await api.review([...others, rule]);
      await checkPaths(rule);
      onSave(rule);
    } catch (error) {
      setProblem(failureText(error));
    }
  };

  const title = original ? "Edit Rule" : "Add Rule";
  if (!choice) {
    return (
      <Dialog
        key="choices"
        title={title}
        onClose={onClose}
        className="max-w-2xl"
        footer={
          <Button variant="white" onClick={onClose}>
            Cancel
          </Button>
        }
      >
        <ChoicePicker
          coverage={overview.coverage}
          hasSets={isSet ? null : overview.sets.length > 0}
          onPick={pick}
        />
      </Dialog>
    );
  }

  return (
    // Its own key, so the first field gets the focus once a kind is picked.
    <Dialog
      key="form"
      title={`${title} · ${choice.label}`}
      onClose={onClose}
      footer={
        <>
          {!original && (
            <Button variant="white" className="mr-auto" onClick={() => setChoice(null)}>
              Back
            </Button>
          )}
          <Button variant="white" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" form={formId}>
            {original ? "Save Rule" : "Add Rule"}
          </Button>
        </>
      }
    >
      <div className="flex items-center justify-between gap-2">
        <p className="text-sm">{choice.description}</p>
        <InfoButton topic={choice.label} className="shrink-0" />
      </div>
      <form id={formId} onSubmit={save} noValidate className="flex flex-col gap-4">
        <KindField choice={choice} kind={kind} onChange={changeKind} />
        {visibleFields(kind, values).map((field) => (
          <RuleField
            key={`${kind}-${field.name}`}
            field={field}
            value={values[field.name] ?? ""}
            suggestions={suggest(field, overview)}
            onChange={(value) => {
              setValues((current) => ({ ...current, [field.name]: value }));
              setProblem(null);
            }}
          />
        ))}
      </form>
      {review && !refusal && <RuleEffect review={review} />}
      {(problem ?? refusal) && <Notice kind="error">{problem ?? refusal}</Notice>}
    </Dialog>
  );
};

function firstValues(original: Rule | null, isOpen: boolean): Values {
  if (original) return ruleValues(original);
  return isOpen ? BLOCKING : {};
}

/** What this machine has to offer for a field. */
function suggest(field: Field, overview: Overview): string[] {
  if (field.type === "set") return overview.sets.map((set) => set.name);
  if (field.type !== "text") return [];
  if (field.suggests === "abstractions") return overview.abstractions;
  if (field.suggests === "profiles") {
    return ["unconfined", ...overview.profiles.map((profile) => profile.name)];
  }
  return [];
}

/** A folder rule on a file, or the other way around, would match nothing. */
async function checkPaths(rule: Rule): Promise<void> {
  for (const field of visibleFields(rule.kind, ruleValues(rule))) {
    if (field.type !== "path") continue;
    const kind = await api.pathKind(String(rule[field.name]));
    if (kind !== null && kind !== field.picks) {
      throw new Error(
        kind === "folder"
          ? `${field.label} is a folder. Choose a file.`
          : `${field.label} is a file. Choose a folder.`
      );
    }
  }
}
