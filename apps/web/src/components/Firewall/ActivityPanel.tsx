import { failureText } from "@web/api";
import Button from "@web/components/Button/Button";
import { ConfirmDialog } from "@web/components/Dialog/ConfirmDialog";
import { Notice } from "@web/components/Layout/Notice";
import {
  type ActivitySettings,
  type ActivityView,
  type FirewallEntry,
  useFirewall,
} from "@web/state/FirewallProvider";
import { useEffect, useState } from "react";

type Filter = "all" | FirewallEntry["kind"];
type Destination = Extract<FirewallEntry, { kind: "blocked" }>;
const FILTERS: Record<Filter, string> = {
  all: "All Events",
  allowed: "Allowed",
  blocked: "Blocked",
  change: "Changes",
};
const CHANGES: Record<Extract<FirewallEntry, { kind: "change" }>["change"], string> = {
  network: "Network Changed",
  vpn_up: "VPN Connected",
  vpn_down: "VPN Disconnected",
  rules: "Firewall Rules Changed",
  firewall_on: "Firewall Turned On",
  firewall_off: "Firewall Turned Off",
};

function eventLabel(entry: FirewallEntry, name: (app: string) => string) {
  return entry.kind === "change" ? CHANGES[entry.change] : name(entry.app);
}

function site(entry: Destination) {
  return entry.domain ?? entry.destination;
}

export function ActivityPanel({ name }: { name: (app: string) => string }) {
  const { snapshot, refresh, isBusy, change } = useFirewall();
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const [clearing, setClearing] = useState(false);
  const [allow, setAllow] = useState<Destination | null>(null);
  const view = snapshot?.activity;
  const needle = query.trim();
  const { needsSearch, selection } = useActivityFilter(view, filter, needle);
  if (!view) {
    return (
      <Notice kind="info">
        {snapshot?.activity_problem ??
          "Activity is available while the firewall service is running."}
      </Notice>
    );
  }

  const rows = needsSearch
    ? (selection?.rows ?? [])
    : view.entries.filter((entry) => {
        const target = entry.kind === "change" ? "" : `${entry.domain ?? ""} ${entry.destination}`;
        return (
          (filter === "all" || entry.kind === filter) &&
          `${eventLabel(entry, name)} ${target}`.toLowerCase().includes(needle.toLowerCase())
        );
      });
  const rules = new Map(snapshot.rules.map((rule) => [rule.app, rule]));
  const allowTarget = () => {
    if (!allow) return;
    const existing = rules.get(allow.app);
    if (!existing || (existing.mode !== "block" && existing.mode !== "limit")) {
      setAllow(null);
      return;
    }
    const sites = [...new Set([...(existing.sites ?? []), site(allow)])];
    void change({ op: "put", rule: { ...existing, mode: "limit", sites } }).then(() =>
      setAllow(null)
    );
  };

  return (
    <section aria-label="Firewall Activity" className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold">Activity</h2>
        <div className="flex flex-wrap gap-2">
          <Button variant="white" disabled={isBusy} onClick={() => void refresh()}>
            Refresh
          </Button>
          <Button
            variant="white"
            disabled={isBusy || !view.entries.length}
            onClick={() => setClearing(true)}
          >
            Clear Activity
          </Button>
        </div>
      </div>
      {view.recovered && (
        <Notice kind="warning">
          Palladium started a new log after finding damage in the activity database.
        </Notice>
      )}
      <ActivityOptions key={JSON.stringify(view.settings)} settings={view.settings} />
      <div className="flex flex-wrap gap-2">
        <select
          className="field max-w-40"
          aria-label="Filter Events"
          value={filter}
          onChange={(event) => setFilter(event.target.value as Filter)}
        >
          {Object.entries(FILTERS).map(([id, label]) => (
            <option key={id} value={id}>
              {label}
            </option>
          ))}
        </select>
        <input
          type="search"
          className="field max-w-sm"
          aria-label="Search Activity"
          placeholder="Search Activity"
          value={query}
          maxLength={100}
          onChange={(event) => setQuery(event.target.value)}
        />
      </div>
      {needsSearch && selection?.problem && <Notice kind="warning">{selection.problem}</Notice>}
      <ul className="row-list" aria-busy={needsSearch && !selection}>
        {rows.map((entry) => (
          <ActivityRow
            key={JSON.stringify(entry)}
            name={name}
            entry={entry}
            onAllow={setAllow}
            canAllow={
              entry.kind === "blocked" &&
              ["block", "limit"].includes(rules.get(entry.app)?.mode ?? "")
            }
          />
        ))}
        {!rows.length && !selection?.problem && (
          <li className="hint px-3 py-3">
            {needsSearch && !selection ? "Searching Activity…" : "No matching activity."}
          </li>
        )}
      </ul>
      {clearing && (
        <ConfirmDialog
          title="Clear Firewall Activity?"
          description="This clears the saved connection and change history."
          action="Clear Activity"
          isLocked={isBusy}
          onClose={() => setClearing(false)}
          onConfirm={() => {
            void change({ op: "clear_activity" }).then(() => setClearing(false));
          }}
        />
      )}
      {allow && (
        <ConfirmDialog
          title={`Allow ${site(allow)}?`}
          description={`${name(allow.app)} can reach this destination and any destinations already allowed by its site rule.`}
          action="Allow Destination"
          isLocked={isBusy}
          onClose={() => setAllow(null)}
          onConfirm={allowTarget}
        />
      )}
    </section>
  );
}

function useActivityFilter(view: ActivityView | null | undefined, filter: Filter, needle: string) {
  const { isBusy, isPractice, readActivity } = useFirewall();
  const key = JSON.stringify([filter, needle]);
  const [result, setResult] = useState<{
    key: string;
    source: ActivityView;
    rows: FirewallEntry[];
    problem?: string;
  }>();
  const needsSearch = !isPractice && (filter !== "all" || needle !== "");
  useEffect(() => {
    if (!needsSearch || !view || isBusy) return;
    let active = true;
    const timer = window.setTimeout(() => {
      void readActivity({
        kind: filter === "all" ? undefined : filter,
        search: needle || undefined,
      }).then(
        (answer) => {
          if (active && answer) setResult({ key, source: view, rows: answer.entries });
        },
        (error) => {
          if (active) setResult({ key, source: view, rows: [], problem: failureText(error) });
        }
      );
    }, 180);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [filter, isBusy, key, needle, needsSearch, readActivity, view]);
  const selection = result?.key === key && result.source === view ? result : undefined;
  return { needsSearch, selection };
}

function ActivityRow({
  entry,
  name,
  canAllow,
  onAllow,
}: {
  entry: FirewallEntry;
  name: (app: string) => string;
  canAllow: boolean;
  onAllow: (entry: Destination) => void;
}) {
  const { isBusy } = useFirewall();
  const detail = entry.kind === "change" ? "" : (entry.domain ?? entry.destination);
  const unknown =
    entry.kind === "blocked" &&
    (entry.reason === "sites" || entry.reason === "except") &&
    !entry.domain;
  const time = entry.last ? new Date(entry.last * 1000).toLocaleString() : "";
  return (
    <li className="flex flex-wrap items-center gap-3 px-3 py-2">
      <div className="min-w-0 flex-1">
        <p className="font-medium [overflow-wrap:anywhere]">{eventLabel(entry, name)}</p>
        <p className="hint [overflow-wrap:anywhere]">
          {[
            detail,
            unknown ? "Name unknown" : "",
            time,
            `${entry.count} ${entry.count === 1 ? "event" : "events"}`,
          ]
            .filter(Boolean)
            .join(" · ")}
        </p>
      </div>
      {entry.kind === "allowed" && <span className="badge">Allowed by Palladium</span>}
      {entry.kind === "blocked" && (
        <Button variant="white" disabled={isBusy || !canAllow} onClick={() => onAllow(entry)}>
          Allow
        </Button>
      )}
    </li>
  );
}

function ActivityOptions({ settings }: { settings: ActivitySettings }) {
  const { change, isBusy } = useFirewall();
  const [days, setDays] = useState(String(settings.retention_days));
  const [allowed, setAllowed] = useState(settings.allowed);
  const retention = Number(days);
  const valid = days !== "" && Number.isInteger(retention) && retention >= 1 && retention <= 30;
  return (
    <details className="card">
      <summary className="cursor-pointer font-medium">Activity Settings</summary>
      <form
        className="mt-3 flex flex-wrap items-end gap-3"
        onSubmit={(event) => {
          event.preventDefault();
          if (valid)
            void change({ op: "set_activity", settings: { allowed, retention_days: retention } });
        }}
      >
        <label className="flex flex-col gap-1">
          <span className="text-sm">Keep Activity (Days)</span>
          <input
            type="number"
            className="field w-32"
            min={1}
            max={30}
            required
            value={days}
            onChange={(event) => setDays(event.target.value)}
          />
        </label>
        <label className="flex items-center gap-2 py-2 text-sm">
          <input
            type="checkbox"
            checked={!allowed}
            onChange={(event) => setAllowed(!event.target.checked)}
          />
          Blocked Only
        </label>
        <Button
          type="submit"
          disabled={
            !valid ||
            isBusy ||
            (retention === settings.retention_days && allowed === settings.allowed)
          }
        >
          Save
        </Button>
      </form>
    </details>
  );
}
