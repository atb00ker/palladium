import type { Status } from "@web/api";
import { AddAppsDialog } from "@web/components/Apps/AddAppsDialog";
import { AppInitial } from "@web/components/Apps/AppLink";
import { OriginFilter } from "@web/components/Apps/OriginFilter";
import Button from "@web/components/Button/Button";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { AppLoading } from "@web/components/Suspense/AppLoading";
import { appPath } from "@web/routes/path";
import { type Catalog, type CatalogRow, catalogRows, FILTERS, MODES } from "@web/rules/catalog";
import { useAppGroups } from "@web/state/AppGroups";
import { useProfiles } from "@web/state/ProfilesProvider";
import { useState } from "react";
import {
  LuArrowDownAZ,
  LuArrowDownZA,
  LuChevronDown,
  LuChevronRight,
  LuEye,
  LuPlus,
  LuSearch,
  LuX,
} from "react-icons/lu";
import { Link, useSearchParams } from "react-router-dom";

export default function AppsPage() {
  const { overview, drafts, isLoading } = useProfiles();
  const groups = useAppGroups();
  const [params, setParams] = useSearchParams();
  const [adding, setAdding] = useState<string[] | null>(null);
  if (!overview) return isLoading ? <AppLoading /> : null;

  // A dashboard link must show all matches even when the last search was narrower.
  const filter = params.get("rules");
  const selected = params.get("status");
  const status = selected && Object.hasOwn(MODES, selected) ? (selected as Status) : undefined;
  const catalog: Catalog = {
    ...groups.catalog,
    ...(params.get("group") === "all" && { origin: "all", query: "" }),
    ...(filter && Object.hasOwn(FILTERS, filter) && { rules: filter as Catalog["rules"] }),
  };
  const update = (changes: Partial<Catalog>) => {
    groups.setCatalog({ ...catalog, ...changes });
    if (params.toString()) setParams(status && !changes.rules ? { status } : {}, { replace: true });
  };
  const rows = catalogRows(overview, groups, catalog, status);
  const SortIcon = catalog.descending ? LuArrowDownZA : LuArrowDownAZ;
  return (
    <div className="page-body">
      <PageTitle page="Applications" />
      <header className="flex items-center justify-between gap-3">
        <h1 className="font-semibold text-xl">Applications</h1>
        <Button
          className="gap-1.5"
          onClick={() => setAdding([])}
          disabled={Boolean(overview.problem)}
        >
          <LuPlus aria-hidden /> Add Applications
        </Button>
      </header>
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative min-w-44 flex-1">
          <LuSearch aria-hidden className="absolute top-2.5 left-3 size-4 text-slate-400" />
          <input
            type="search"
            className="field pl-9"
            placeholder="Find an Application"
            aria-label="Find an Application"
            value={catalog.query}
            maxLength={100}
            onChange={(event) => update({ query: event.target.value })}
          />
        </div>
        <div className="w-56">
          <OriginFilter value={catalog.origin} onChange={(origin) => update({ origin })} />
        </div>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap gap-1">
          {Object.entries(FILTERS).map(([value, label]) => (
            <button
              type="button"
              key={value}
              className={`nav-link ${catalog.rules === value ? "nav-link-active" : ""}`}
              aria-pressed={catalog.rules === value}
              onClick={() => update({ rules: value as Catalog["rules"] })}
            >
              {label}
            </button>
          ))}
        </div>
        <label className="relative flex items-center gap-2 text-slate-600 text-sm dark:text-slate-300">
          Sort by
          <SortIcon aria-hidden className="pointer-events-none absolute right-[6.4rem] size-4" />
          <select
            className="field w-32 cursor-pointer appearance-none py-1.5 pr-6 pl-8"
            value={catalog.descending ? "desc" : "asc"}
            onChange={(event) => update({ descending: event.target.value === "desc" })}
          >
            <option value="asc">Name A–Z</option>
            <option value="desc">Name Z–A</option>
          </select>
          <LuChevronDown aria-hidden className="pointer-events-none absolute right-2 size-4" />
        </label>
      </div>
      {status && (
        <button
          className="nav-link nav-link-active self-start"
          type="button"
          aria-label={`Clear ${MODES[status]} Filter`}
          onClick={() => update({ rules: "with" })}
        >
          {MODES[status]} <LuX aria-hidden />
        </button>
      )}
      {rows.length ? (
        <ul aria-label="Applications" className="row-list">
          {rows.map((row) => {
            const style =
              "flex w-full items-center gap-3 rounded-lg px-4 py-2.5 text-left hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-blue-500 disabled:cursor-not-allowed dark:hover:bg-slate-700/50";
            return "profile" in row ? (
              <li key={`profile:${row.profile.filename}`}>
                <Link className={style} to={appPath(row.profile.filename)}>
                  <Row
                    row={row}
                    readOnly={Boolean(
                      overview.problem || (row.profile.problem && !row.profile.declarations?.length)
                    )}
                    pending={row.profile.filename in drafts}
                  />
                  <LuChevronRight
                    aria-hidden
                    className="size-4 shrink-0 text-slate-500 dark:text-slate-400"
                  />
                </Link>
              </li>
            ) : (
              <li key={`app:${row.path}`}>
                <button
                  type="button"
                  className={style}
                  onClick={() => setAdding([row.path])}
                  disabled={Boolean(overview.problem)}
                >
                  <Row row={row} />
                  <span className="sr-only">Add Rules</span>
                  <LuPlus
                    aria-hidden
                    className="size-4 shrink-0 text-slate-500 dark:text-slate-400"
                  />
                </button>
              </li>
            );
          })}
        </ul>
      ) : (
        <p className="hint">No applications match these filters.</p>
      )}
      {adding && (
        <AddAppsDialog overview={overview} chosen={adding} onClose={() => setAdding(null)} />
      )}
    </div>
  );
}

const LABELS = {
  ...MODES,
  mixed: "Mixed Modes",
  unused: "No Active Limits",
  unconfigured: "Without Rules",
};
const DOTS: Partial<Record<CatalogRow["status"], string>> = {
  on: "bg-emerald-500",
  watching: "bg-blue-500",
  inactive: "bg-amber-500",
};

function Row({
  row,
  readOnly,
  pending,
}: {
  row: CatalogRow;
  readOnly?: boolean;
  pending?: boolean;
}) {
  return (
    <>
      {row.icon ? (
        <img src={row.icon} className="size-6 shrink-0 rounded object-contain" alt="" />
      ) : (
        <AppInitial title={row.title} />
      )}
      <span className="min-w-0 flex-1">
        <span className="block truncate font-medium text-sm" title={row.title}>
          {row.title}
        </span>
        <span className="hint block truncate" title={row.program}>
          {row.program}
        </span>
      </span>
      {pending && (
        <span className="size-2 shrink-0 rounded-full bg-amber-500" title="Pending Changes">
          <span className="sr-only">Pending Changes</span>
        </span>
      )}
      {readOnly && (
        <span title="Read Only">
          <LuEye aria-hidden className="size-4 text-slate-500" />
          <span className="sr-only">Read Only</span>
        </span>
      )}
      <span className="flex items-center gap-2 text-slate-600 text-xs dark:text-slate-300">
        <span className={`size-2 rounded-full ${DOTS[row.status] ?? "bg-slate-400"}`} aria-hidden />
        {LABELS[row.status]}
      </span>
    </>
  );
}
