import { AddAppsDialog } from "@web/components/Apps/AddAppsDialog";
import { AppChecklist } from "@web/components/Apps/AppChecklist";
import { AppLink } from "@web/components/Apps/AppLink";
import { OriginFilter } from "@web/components/Apps/OriginFilter";
import Button from "@web/components/Button/Button";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { AppLoading } from "@web/components/Suspense/AppLoading";
import { isLimiting, profilePath } from "@web/rules/names";
import { useAppGroups } from "@web/state/AppGroups";
import { useProfiles } from "@web/state/ProfilesProvider";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";

const FILTERS = [
  ["all", "All"],
  ["with", "With Rules"],
  ["without", "Without Rules"],
  ["inactive", "Inactive Profiles"],
] as const;

function matchesStatus(profile: import("@web/api").Profile, status: string | null) {
  if (!status) return true;
  return profile.declarations?.length
    ? profile.declarations.some((entry) => entry.status === status)
    : (profile.status ?? "unknown") === status;
}

export default function AppsPage() {
  const { overview, drafts, isLoading } = useProfiles();
  const groups = useAppGroups();
  const [params, setParams] = useSearchParams();
  const { query, descending } = groups.catalog;
  const [chosen, setChosen] = useState<string[]>([]);
  const [adding, setAdding] = useState(false);
  if (!overview) return isLoading ? <AppLoading /> : null;
  const filter = params.get("rules") ?? groups.catalog.rules;
  const status = params.get("status");
  const origin = params.get("group") === "all" ? "all" : groups.filter;
  const words = query.trim().toLowerCase();
  const matches = (name: string, program: string) =>
    `${name} ${program}`.toLowerCase().includes(words);
  const byName = (first: string, second: string) =>
    descending ? second.localeCompare(first) : first.localeCompare(second);
  const profiles = overview.profiles
    .filter(
      (profile) =>
        (origin === "all" || groups.group(overview, profile) === origin) &&
        matches(groups.title(overview, profile), profilePath(overview, profile)) &&
        (filter !== "inactive" || !isLimiting(overview, profile)) &&
        matchesStatus(profile, status)
    )
    .sort((first, second) => byName(groups.title(overview, first), groups.title(overview, second)));
  const without = overview.applications.unprotected
    .filter((app) => (origin === "all" || app.origin === origin) && matches(app.name, app.path))
    .sort((first, second) => byName(first.name, second.name));
  const picked = chosen.filter((program) => without.some((app) => app.path === program));
  const showProfiles = filter !== "without";
  const showWithout = !status && (filter === "all" || filter === "without");

  return (
    <div className="page-body">
      <PageTitle page="Apps" />
      <header className="flex items-center justify-between gap-3">
        <h1 className="font-semibold text-xl">Apps</h1>
        <Button onClick={() => setAdding(true)} disabled={Boolean(overview.problem)}>
          {picked.length ? `Add Selected (${picked.length})` : "Add Apps"}
        </Button>
      </header>
      <input
        type="search"
        className="field"
        placeholder="Find an App"
        aria-label="Find an App"
        value={query}
        maxLength={100}
        onChange={(event) => groups.setCatalog({ ...groups.catalog, query: event.target.value })}
      />
      <div className="flex flex-wrap justify-between gap-3">
        <div className="flex flex-wrap gap-1">
          {FILTERS.map(([value, label]) => (
            <button
              type="button"
              className="nav-link"
              key={value}
              aria-pressed={filter === value && !status}
              onClick={() => {
                groups.setCatalog({ ...groups.catalog, rules: value });
                setParams((current) => {
                  const next = new URLSearchParams(current);
                  next.delete("status");
                  next.set("rules", value);
                  return next;
                });
              }}
            >
              {label}
            </button>
          ))}
        </div>
        <button
          type="button"
          className="nav-link"
          onClick={() => groups.setCatalog({ ...groups.catalog, descending: !descending })}
        >
          {descending ? "Name Z–A" : "Name A–Z"}
        </button>
        <OriginFilter
          value={origin}
          onChange={(value) => {
            groups.setFilter(value);
            setParams(
              (current) => {
                const next = new URLSearchParams(current);
                next.delete("group");
                return next;
              },
              { replace: true }
            );
          }}
        />
      </div>
      {status && <p className="hint">Filtered by profile mode</p>}
      {showProfiles && profiles.length > 0 && (
        <section>
          <h2 className="mb-2 font-semibold">
            {filter === "inactive" ? "Inactive Profiles" : "With Rules"}
          </h2>
          <ul className="row-list">
            {profiles.map((profile) => (
              <li key={profile.filename}>
                <AppLink
                  filename={profile.filename}
                  title={groups.title(overview, profile)}
                  programPath={profilePath(overview, profile)}
                  icon={
                    groups.icon(profile) ?? overview.applications.subjects[profile.filename]?.icon
                  }
                  status={profile.status}
                  hasChanges={profile.filename in drafts}
                  isReadOnly={Boolean(profile.problem ?? overview.problem)}
                />
              </li>
            ))}
          </ul>
        </section>
      )}
      {showWithout && without.length > 0 && (
        <section>
          <h2 className="mb-2 font-semibold">Without Rules</h2>
          <AppChecklist
            label="Apps Without Rules"
            applications={without}
            chosen={picked}
            onChange={setChosen}
          />
        </section>
      )}
      {(!showProfiles || !profiles.length) && (!showWithout || !without.length) && (
        <p className="hint">No apps match these filters.</p>
      )}
      {adding && (
        <AddAppsDialog overview={overview} chosen={picked} onClose={() => setAdding(false)} />
      )}
    </div>
  );
}
