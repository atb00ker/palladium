import { ActivityPanel } from "@web/components/Firewall/ActivityPanel";
import { FirewallStatus } from "@web/components/Firewall/FirewallStatus";
import { NetworkScope } from "@web/components/Firewall/NetworkScope";
import RuleEditor, { MODES } from "@web/components/Firewall/RuleEditor";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { useFirewall } from "@web/state/FirewallProvider";
import { type ReactNode, useState } from "react";
import { Link } from "react-router-dom";

export const FIREWALL_VIEWS = {
  Applications: "/firewall/applications",
  Activity: "/firewall/activity",
};

type View = keyof typeof FIREWALL_VIEWS;

export function FirewallPage({
  applications,
  windowsView,
  actions,
}: {
  applications?: Map<string, string>;
  windowsView?: View;
  actions?: (select: (app: string) => void) => ReactNode;
}) {
  const { snapshot, isBusy } = useFirewall();
  const [view, setView] = useState<View>("Applications");
  const [selected, setSelected] = useState("");
  const [search, setSearch] = useState("");
  const isWindows = windowsView !== undefined;
  const activeView = windowsView ?? view;
  const names = new Map(applications);
  const rules = snapshot?.rules ?? [];
  const modes = new Map(rules.map(({ app, mode }) => [app, mode]));
  const available = snapshot?.status.kind === "available";
  const pending = snapshot?.status.kind === "available" && snapshot.status.pending !== undefined;
  const selectedRule = rules.find(({ app }) => app === selected);
  const name = (app: string) => names.get(app) ?? (isWindows ? executableName(app) : app);
  for (const rule of rules) names.set(rule.app, name(rule.app));
  const listed = [...names.entries()]
    .filter(([app, label]) =>
      (isWindows ? `${label} ${app}` : label).toLowerCase().includes(search.toLowerCase())
    )
    .sort(([, first], [, second]) => first.localeCompare(second));

  return (
    <div className="page-body">
      <PageTitle page="Firewall" />
      <h1 className="font-semibold text-xl">Firewall</h1>
      <FirewallStatus controls isWindows={isWindows} />
      {!isWindows && <NetworkScope names={names} />}
      <FirewallViews active={activeView} isWindows={isWindows} select={setView} />
      {activeView === "Applications" && (
        <>
          {actions?.((app) => {
            setSelected(
              rules.find((rule) => rule.app.toLowerCase() === app.toLowerCase())?.app ?? app
            );
          })}
          {selected && available && (
            <section
              aria-label={`Firewall rules for ${name(selected)}`}
              className="flex flex-col gap-2"
            >
              <div>
                <h2 className="font-semibold [overflow-wrap:anywhere]">{name(selected)}</h2>
                {isWindows && name(selected) !== selected && (
                  <p className="hint [overflow-wrap:anywhere]">{selected}</p>
                )}
              </div>
              <RuleEditor
                key={JSON.stringify([selected, selectedRule])}
                app={selected}
                name={name(selected)}
                rule={selectedRule}
                isWindows={isWindows}
                onRemove={() => setSelected("")}
              />
            </section>
          )}
          {(!isWindows || names.size > 0) && (
            <input
              type="search"
              className="field max-w-sm"
              aria-label="Find an Application"
              placeholder="Find an Application"
              value={search}
              maxLength={100}
              onChange={(event) => setSearch(event.target.value)}
            />
          )}
          {isWindows && available && listed.length === 0 && !selected && (
            <p className="hint">
              {search ? "No matching applications." : "No application rules yet."}
            </p>
          )}
          {(!isWindows || listed.length > 0) && (
            <ul className="row-list" aria-label="Firewall Applications">
              {listed.map(([app, label]) => (
                <li key={app}>
                  <button
                    type="button"
                    className={`nav-link w-full ${selected === app ? "nav-link-active" : ""}`}
                    disabled={!available || (isWindows && (pending || isBusy))}
                    aria-pressed={selected === app}
                    onClick={() => setSelected(app)}
                  >
                    <span className="min-w-0 flex-1 text-left">
                      <span className="block truncate" title={label}>
                        {label}
                      </span>
                      {isWindows && label !== app && (
                        <span className="hint block truncate" title={app}>
                          {app}
                        </span>
                      )}
                    </span>
                    {available && <span className="hint">{MODES[modes.get(app) ?? "allow"]}</span>}
                  </button>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
      {activeView === "Activity" && <ActivityPanel name={name} isWindows={isWindows} />}
    </div>
  );
}

function FirewallViews({
  active,
  isWindows,
  select,
}: {
  active: View;
  isWindows: boolean;
  select: (view: View) => void;
}) {
  return (
    <nav aria-label="Firewall Views" className="flex gap-2 border-line border-b pb-2">
      {(["Applications", "Activity"] as const).map((view) => {
        const className = `nav-link ${view === active ? "nav-link-active" : ""}`;
        return isWindows ? (
          <Link
            key={view}
            to={FIREWALL_VIEWS[view]}
            className={className}
            aria-current={view === active ? "page" : undefined}
          >
            {view}
          </Link>
        ) : (
          <button
            type="button"
            className={className}
            key={view}
            aria-current={view === active ? "page" : undefined}
            onClick={() => select(view)}
          >
            {view}
          </button>
        );
      })}
    </nav>
  );
}

function executableName(app: string) {
  return app.split(/[/\\]/).at(-1) || app;
}
