import { api, failureText } from "@web/api";
import Button from "@web/components/Button/Button";
import type { Field, Option } from "@web/rules/fields";
import { type FC, useId, useState } from "react";

type RuleFieldProps = {
  field: Field;
  value: string | boolean;
  /** Names to offer for a field that suggests some. */
  suggestions: string[];
  onChange: (value: string | boolean) => void;
};

function choicesOf(field: Field, sets: string[]): Option[] | null {
  if (field.type === "select") return field.options;
  if (field.type !== "set") return null;
  return [
    { value: "", label: "Choose a Rule Set" },
    ...sets.map((name) => ({ value: name, label: name })),
  ];
}

export const RuleField: FC<RuleFieldProps> = ({ field, value, suggestions, onChange }) => {
  const id = useId();
  const [problem, setProblem] = useState<string | null>(null);

  if (field.type === "check") {
    return (
      <label className="flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          className="size-4 accent-blue-600"
          checked={value === true}
          onChange={(event) => onChange(event.target.checked)}
        />
        {field.label}
      </label>
    );
  }

  const options = choicesOf(field, suggestions);
  const text = String(value);
  const shared = {
    id,
    value: text,
    className: "field",
    "aria-describedby": field.hint || problem ? `${id}-hint` : undefined,
  };

  const browse = async (kind: "file" | "folder") => {
    try {
      const picked = await api.pick(kind);
      setProblem(null);
      if (picked !== null) onChange(picked);
    } catch (error) {
      setProblem(failureText(error));
    }
  };

  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className="font-medium text-sm">
        {field.label}
        {field.isOptional && field.type === "text" && (
          <span className="hint font-normal"> (optional)</span>
        )}
      </label>
      {options && (
        <select {...shared} onChange={(event) => onChange(event.target.value)}>
          {options.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      )}
      {field.type === "path" && (
        <div className="flex gap-2">
          <input
            {...shared}
            type="text"
            spellCheck={false}
            autoComplete="off"
            placeholder={field.picks === "folder" ? "/path/to/folder" : "/path/to/file"}
            onChange={(event) => onChange(event.target.value)}
          />
          <Button
            variant="white"
            className="shrink-0"
            onClick={() => browse(field.picks)}
            aria-label={`Browse for ${field.label}`}
          >
            Browse
          </Button>
        </div>
      )}
      {field.type === "text" && (
        <>
          <input
            {...shared}
            type="text"
            spellCheck={false}
            autoComplete="off"
            list={field.suggests ? `${id}-list` : undefined}
            placeholder={field.placeholder}
            onChange={(event) => onChange(event.target.value)}
          />
          {field.suggests && (
            <datalist id={`${id}-list`}>
              {suggestions.map((name) => (
                <option key={name} value={name} />
              ))}
            </datalist>
          )}
        </>
      )}
      {field.type === "number" && (
        <input
          {...shared}
          type="number"
          min={0}
          step={1}
          onChange={(event) => onChange(event.target.value)}
        />
      )}
      {(problem || field.hint) && (
        <p id={`${id}-hint`} className={problem ? "error-text" : "hint"}>
          {problem ?? field.hint}
        </p>
      )}
    </div>
  );
};
