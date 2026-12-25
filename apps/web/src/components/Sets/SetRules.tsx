import type { Overview, Review, Rule, StoredSet } from "@web/api";
import Button from "@web/components/Button/Button";
import { EditableRule } from "@web/components/Rules/EditableRule";
import { RuleDialog } from "@web/components/Rules/RuleDialog";
import { missingRules } from "@web/rules/changes";
import { setUsers } from "@web/rules/names";
import { type FC, useState } from "react";
import { LuPlus } from "react-icons/lu";

type SetRulesProps = {
  overview: Overview;
  stored: StoredSet | null;
  rules: Rule[];
  reviews: Review[] | undefined;
  isDisabled: boolean;
  onChange: (rules: Rule[]) => void;
};

/** The rules of a set, with who follows them. */
export const SetRules: FC<SetRulesProps> = ({
  overview,
  stored,
  rules,
  reviews,
  isDisabled,
  onChange,
}) => {
  const [editing, setEditing] = useState<{ index: number | null } | null>(null);
  const users = stored ? setUsers(overview, stored) : [];
  const added = missingRules(rules, stored?.rules ?? []);
  const original = editing === null || editing.index === null ? null : rules[editing.index];

  const save = (rule: Rule) => {
    onChange(original ? rules.map((item) => (item === original ? rule : item)) : [...rules, rule]);
    setEditing(null);
  };

  return (
    <>
      <div className="flex items-center justify-between gap-3">
        <p className="hint">
          {users.length > 0
            ? `Changes reach ${users.join(", ")} as soon as you save.`
            : "Applications follow these rules once you add the set to them."}
        </p>
        <Button
          variant="white"
          className="gap-1.5"
          disabled={isDisabled}
          onClick={() => setEditing({ index: null })}
        >
          <LuPlus aria-hidden /> Add Rule
        </Button>
      </div>
      <ul className="row-list" aria-label="Rules">
        {rules.map((rule, index) => (
          <EditableRule
            key={JSON.stringify(rule)}
            rule={rule}
            review={reviews?.[index]}
            isNew={stored !== null && added.includes(rule)}
            isDisabled={isDisabled}
            onEdit={() => setEditing({ index })}
            onRemove={() => onChange(rules.filter((item) => item !== rule))}
          />
        ))}
        {rules.length === 0 && (
          <li className="hint px-4 py-8 text-center">Add the first rule of this set.</li>
        )}
      </ul>
      {editing && (
        <RuleDialog
          overview={overview}
          original={original ?? null}
          others={rules.filter((item) => item !== original)}
          isOpen
          isSet
          onClose={() => setEditing(null)}
          onSave={save}
        />
      )}
    </>
  );
};
