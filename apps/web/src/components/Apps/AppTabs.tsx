import type { FC } from "react";

const TABS = ["Your Rules", "Blocked", "Built-In Rules", "Source Text", "Internet"] as const;

export type Tab = (typeof TABS)[number];

type AppTabsProps = {
  current: Tab;
  /** How many blocked actions there are to see. */
  blocked: number;
  onChange: (tab: Tab) => void;
};

export const AppTabs: FC<AppTabsProps> = ({ current, blocked, onChange }) => (
  <nav aria-label="Rules" className="-mb-px mt-3 flex flex-wrap gap-x-5">
    {TABS.map((name) => (
      <button
        key={name}
        type="button"
        aria-current={current === name ? "page" : undefined}
        onClick={() => onChange(name)}
        className={`border-b-2 pt-1 pb-2.5 font-medium text-sm focus-visible:outline-2 focus-visible:outline-blue-500 ${
          current === name
            ? "border-blue-600 text-blue-700 dark:border-blue-400 dark:text-blue-300"
            : "border-transparent text-slate-600 hover:border-slate-300 dark:text-slate-300"
        }`}
      >
        {name}
        {name === "Blocked" && blocked > 0 && <span className="badge ml-1.5">{blocked}</span>}
      </button>
    ))}
  </nav>
);
