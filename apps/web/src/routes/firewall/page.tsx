import type { Overview } from "@web/api";
import { ActivityPanel } from "@web/components/Firewall/ActivityPanel";
import { FirewallStatus } from "@web/components/Firewall/FirewallStatus";
import RuleEditor, { MODES } from "@web/components/Firewall/RuleEditor";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { type FirewallRule, useFirewall } from "@web/state/FirewallProvider";
import { useProfiles } from "@web/state/ProfilesProvider";
import { useState } from "react";

export default function FirewallPage() {
  const { snapshot } = useFirewall();
  const { overview } = useProfiles();
  const [tab, setTab] = useState<"Applications" | "Activity">("Applications");
  const [selected, setSelected] = useState("");
  const [search, setSearch] = useState("");
  const rules = snapshot?.rules ?? [];
  const names = applicationNames(overview, rules);
  const modes = new Map(rules.map(({ app, mode }) => [app, mode]));
  const selectedRule = snapshot?.rules.find(({ app }) => app === selected);
  const name = (app: string) => names.get(app) ?? app;
  const available = snapshot?.status.kind === "available";

  return (
    <div className="page-body">
      <PageTitle page="Firewall" />
      <h1 className="font-semibold text-xl">Firewall</h1>
      <FirewallStatus controls />
      <nav aria-label="Firewall Views" className="flex gap-2 border-line border-b pb-2">
        {(["Applications", "Activity"] as const).map((view) => (
          <button
            type="button"
            className={`nav-link ${view === tab ? "nav-link-active" : ""}`}
            key={view}
            aria-current={view === tab ? "page" : undefined}
            onClick={() => setTab(view)}
          >
            {view}
          </button>
        ))}
      </nav>
      {tab === "Applications" && (
        <>
          {selected && available && (
            <section
              aria-label={`Firewall rules for ${name(selected)}`}
              className="flex flex-col gap-2"
            >
              <h2 className="font-semibold">{name(selected)}</h2>
              <RuleEditor
                key={JSON.stringify([selected, selectedRule])}
                app={selected}
                name={name(selected)}
                rule={selectedRule}
              />
            </section>
          )}
          <input
            type="search"
            className="field max-w-sm"
            aria-label="Find an Application"
            placeholder="Find an Application"
            value={search}
            maxLength={100}
            onChange={(event) => setSearch(event.target.value)}
          />
          <ul className="row-list" aria-label="Firewall Applications">
            {[...names.entries()]
              .filter(([, label]) => label.toLowerCase().includes(search.toLowerCase()))
              .sort(([, first], [, second]) => first.localeCompare(second))
              .map(([app, label]) => (
                <li key={app}>
                  <button
                    type="button"
                    className={`nav-link w-full ${selected === app ? "nav-link-active" : ""}`}
                    disabled={!available}
                    aria-pressed={selected === app}
                    onClick={() => setSelected(app)}
                  >
                    <span className="flex-1 truncate text-left">{label}</span>
                    {available && <span className="hint">{MODES[modes.get(app) ?? "allow"]}</span>}
                  </button>
                </li>
              ))}
          </ul>
        </>
      )}
      {tab === "Activity" && <ActivityPanel name={name} />}
    </div>
  );
}

function applicationNames(overview: Overview | null, rules: FirewallRule[]) {
  const names = new Map<string, string>();
  for (const app of overview?.applications.unprotected ?? []) {
    names.set(app.desktop_id ?? app.path, app.name);
  }
  for (const app of Object.values(overview?.applications.subjects ?? {})) {
    const id = app.desktop_id ?? app.path;
    if (id) names.set(id, app.name || id);
  }
  for (const rule of rules) {
    if (!names.has(rule.app)) names.set(rule.app, rule.app);
  }
  return names;
}
