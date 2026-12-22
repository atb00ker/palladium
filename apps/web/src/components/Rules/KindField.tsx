import type { Choice } from "@web/rules/choices";
import { type FC, useId } from "react";

type KindFieldProps = {
  choice: Choice;
  kind: string;
  onChange: (kind: string) => void;
};

/** Picks between the kinds of rule a choice stands for. Nothing to show when it has one. */
export const KindField: FC<KindFieldProps> = ({ choice, kind, onChange }) => {
  const id = useId();
  if (choice.kinds.length === 1) return null;
  const hint = choice.kinds.find((option) => option.value === kind)?.hint;
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className="font-medium text-sm">
        {choice.kindLabel}
      </label>
      <select
        id={id}
        className="field"
        value={kind}
        aria-describedby={hint ? `${id}-hint` : undefined}
        onChange={(event) => onChange(event.target.value)}
      >
        {choice.kinds.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
      {hint && (
        <p id={`${id}-hint`} className="hint">
          {hint}
        </p>
      )}
    </div>
  );
};
