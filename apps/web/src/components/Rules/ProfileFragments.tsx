import type { Profile } from "@web/api";
import { FragmentEditor } from "@web/components/Rules/FragmentEditor";
import { sharedIncludes } from "@web/components/Rules/ProfileSource";
import { abstractionPath, setPath } from "@web/routes/path";
import { MODES } from "@web/rules/catalog";
import { visiblePath } from "@web/rules/names";
import { LuChevronDown, LuChevronRight, LuLayers } from "react-icons/lu";
import { Link, useSearchParams } from "react-router-dom";

export function ProfileFragments({ profile }: { profile: Profile }) {
  const [params, setParams] = useSearchParams();
  const entries = profile.declarations ?? [];
  const current = entries.find((entry) => entry.label === params.get("profile")) ?? entries[0];
  if (!current) return null;
  const includes = sharedIncludes(current.text);
  return (
    <div className="page-body">
      <div className="flex flex-wrap items-end gap-3">
        <label className="grid min-w-0 max-w-xl flex-1 gap-1.5 font-medium text-sm">
          Profile
          <span className="relative">
            <select
              className="field appearance-none truncate pr-9"
              value={current.label}
              onChange={(event) => setParams({ profile: event.target.value }, { replace: true })}
            >
              {entries.map((entry) => (
                <option key={entry.label} value={entry.label}>
                  {visiblePath(entry.label)}
                </option>
              ))}
            </select>
            <LuChevronDown
              aria-hidden
              className="pointer-events-none absolute right-3 top-3 size-4"
            />
          </span>
        </label>
        <span className="badge mb-2">{MODES[current.status]}</span>
      </div>
      {current.attachments
        .filter((path) => path !== current.label)
        .map((path) => (
          <p key={path} className="hint [overflow-wrap:anywhere]">
            {visiblePath(path)}
          </p>
        ))}
      {includes.length > 0 && (
        <section>
          <h2 className="mb-2 font-semibold text-sm">Shared Rules</h2>
          <ul className="row-list">
            {includes.map((name) => (
              <li key={name}>
                <Link
                  className="nav-link gap-3 px-4 py-3"
                  to={
                    name.startsWith("palladium/") ? setPath(name.slice(10)) : abstractionPath(name)
                  }
                >
                  <LuLayers aria-hidden className="text-blue-600 dark:text-blue-300" />
                  <span className="min-w-0 flex-1 truncate font-medium">{visiblePath(name)}</span>
                  <span className="hint">Open Shared Rules</span>
                  <LuChevronRight aria-hidden />
                </Link>
              </li>
            ))}
          </ul>
        </section>
      )}
      <FragmentEditor
        key={current.label}
        target={{ profile: { filename: profile.filename, label: current.label } }}
      />
    </div>
  );
}
