import type { Origin } from "@web/api";
import type { FC } from "react";

export type OriginChoice = Origin | "all";

const OPTIONS: { value: OriginChoice; label: string; title: string }[] = [
  { value: "user", label: "Yours", title: "Your Applications" },
  { value: "system", label: "System", title: "System Applications" },
  { value: "all", label: "All", title: "All Application Groups" },
];

type OriginFilterProps = {
  value: OriginChoice;
  onChange: (value: OriginChoice) => void;
};

export const OriginFilter: FC<OriginFilterProps> = ({ value, onChange }) => (
  <fieldset className="flex rounded-md bg-slate-100 p-0.5 dark:bg-slate-800">
    <legend className="sr-only">Show Applications</legend>
    {OPTIONS.map((option) => (
      <button
        key={option.value}
        type="button"
        title={option.title}
        aria-pressed={value === option.value}
        onClick={() => onChange(option.value)}
        className={`flex-1 rounded px-2 py-1 font-medium text-xs focus-visible:outline-2 focus-visible:outline-blue-500 ${
          value === option.value
            ? "bg-white text-slate-900 shadow-sm dark:bg-slate-600 dark:text-white"
            : "text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200"
        }`}
      >
        {option.label}
      </button>
    ))}
  </fieldset>
);
