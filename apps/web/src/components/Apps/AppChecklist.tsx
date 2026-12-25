import type { Application } from "@web/api";
import { AppInitial } from "@web/components/Apps/AppLink";
import { visiblePath } from "@web/rules/names";
import type { FC } from "react";

type AppChecklistProps = {
  label: string;
  applications: Application[];
  chosen: string[];
  onChange: (chosen: string[]) => void;
};

/** Apps to pick from, by the path of their program. */
export const AppChecklist: FC<AppChecklistProps> = ({ label, applications, chosen, onChange }) => (
  <ul aria-label={label} className="row-list">
    {applications.map(({ name, path, icon }) => (
      <li key={path}>
        <label className="flex cursor-pointer items-center gap-3 px-4 py-2.5 hover:bg-slate-50 dark:hover:bg-slate-700/50">
          <input
            type="checkbox"
            className="app-checkbox size-5 shrink-0"
            checked={chosen.includes(path)}
            onChange={(event) =>
              onChange(
                event.target.checked ? [...chosen, path] : chosen.filter((item) => item !== path)
              )
            }
          />
          {icon ? (
            <img src={icon} className="size-6 shrink-0 rounded object-contain" alt="" />
          ) : (
            <AppInitial title={name} />
          )}
          <span className="min-w-0">
            <span className="block truncate font-medium text-sm">{name}</span>
            <span className="hint block truncate" title={visiblePath(path)}>
              {visiblePath(path)}
            </span>
          </span>
        </label>
      </li>
    ))}
  </ul>
);
