import type { Overview } from "@web/api";
import Button from "@web/components/Button/Button";
import { ConfirmDialog } from "@web/components/Dialog/ConfirmDialog";
import { FirewallStatus } from "@web/components/Firewall/FirewallStatus";
import RuleEditor, { MODES } from "@web/components/Firewall/RuleEditor";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { type FirewallRule, useFirewall } from "@web/state/FirewallProvider";
import { useProfiles } from "@web/state/ProfilesProvider";
import { useState } from "react";

export default function FirewallPage() {
  const { snapshot, change, isBusy, refresh } = useFirewall();
  const { overview } = useProfiles();
  const [tab, setTab] = useState<"Applications" | "Activity">("Applications");
  const [selected, setSelected] = useState("");
  const [search, setSearch] = useState("");
  const [allow, setAllow] = useState<{ app: string; site: string } | null>(null);
  const rules = snapshot?.rules ?? [];
  const names = applicationNames(overview, rules);
  const modes = new Map(rules.map(({ app, mode }) => [app, mode]));
  const selectedRule = snapshot?.rules.find(({ app }) => app === selected);
  const name = (app: string) => names.get(app) ?? app;
  const available = snapshot?.status.kind === "available";

  const allowSite = () => {
    if (!allow || !snapshot) return;
    const existing = snapshot.rules.find(({ app }) => app === allow.app);
    if (!existing || existing.mode === "allow") {
      setAllow(null);
      return;
    }
    const sites = [...new Set([...(existing.sites ?? []), allow.site])];
    void change({ op: "put", rule: { ...existing, app: allow.app, mode: "limit", sites } }).then(
      () => setAllow(null)
    );
  };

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
      {tab === "Activity" && (
        <section aria-label="Firewall Activity" className="flex flex-col gap-3">
          <div className="flex items-center justify-between gap-2">
            <h2 className="font-semibold">Blocked Connections</h2>
            <Button variant="white" disabled={isBusy || !available} onClick={() => void refresh()}>
              Refresh
            </Button>
          </div>
          {!snapshot?.activity.length && <p className="hint">No blocked connections to show.</p>}
          <ul className="row-list">
            {snapshot?.activity.map((entry) => (
              <li
                key={JSON.stringify([entry.app, entry.destination, entry.reason])}
                className="flex flex-wrap items-center gap-3 px-3 py-2"
              >
                <div className="min-w-0 flex-1">
                  <p className="font-medium [overflow-wrap:anywhere]">{name(entry.app)}</p>
                  <p className="hint [overflow-wrap:anywhere]">
                    {entry.domain ?? entry.destination} · {entry.count}{" "}
                    {entry.count === 1 ? "attempt" : "attempts"}
                  </p>
                </div>
                <Button
                  variant="white"
                  disabled={
                    isBusy ||
                    !available ||
                    !modes.has(entry.app) ||
                    modes.get(entry.app) === "allow"
                  }
                  onClick={() =>
                    setAllow({ app: entry.app, site: entry.domain ?? entry.destination })
                  }
                >
                  Allow
                </Button>
              </li>
            ))}
          </ul>
        </section>
      )}
      {allow && (
        <ConfirmDialog
          title={`Allow ${allow.site}?`}
          description={`${name(allow.app)} can reach this destination and any destinations already allowed by its site rule.`}
          action="Allow Destination"
          isLocked={isBusy}
          onClose={() => setAllow(null)}
          onConfirm={allowSite}
        />
      )}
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
