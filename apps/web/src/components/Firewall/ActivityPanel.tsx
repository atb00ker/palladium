import { failureText } from "@web/api";
import Button from "@web/components/Button/Button";
import { ConfirmDialog } from "@web/components/Dialog/ConfirmDialog";
import { Notice } from "@web/components/Layout/Notice";
import {
  type ActivitySettings,
  type ActivityView,
  type FirewallEntry,
  type FirewallRule,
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

export function ActivityPanel({
  name,
  isWindows = false,
}: {
  name: (app: string) => string;
  isWindows?: boolean;
}) {
  const { snapshot, isBusy, change } = useFirewall();
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const [allow, setAllow] = useState<(Destination & { expectedRevision?: string }) | null>(null);
  const view = snapshot?.activity;
  const status = snapshot?.status.kind === "available" ? snapshot.status : undefined;
  const allowedSupported = status?.activity_allowed_supported !== false;
  const { revision, hasPending } = editScope(status?.rules_revision, status?.pending, isWindows);
  const filters = Object.entries(FILTERS).filter(([id]) => id !== "allowed" || allowedSupported);
  const activeFilter = filters.some(([id]) => id === filter) ? filter : "all";
  const needle = query.trim();
  const { needsSearch, selection } = useActivityFilter(view, activeFilter, needle);
  if (!view) {
    return (
      <ActivityUnavailable
        problem={snapshot?.activity_problem}
        canRetry={isWindows && status !== undefined}
      />
    );
  }

  const rows = needsSearch
    ? (selection?.rows ?? [])
    : view.entries.filter(activityMatch(activeFilter, needle, name));
  const key = (app: string) => (isWindows ? app.toLowerCase() : app);
  const rules = new Map(snapshot.rules.map((rule) => [key(rule.app), rule]));
  const allowTarget = () => {
    if (!allow) return;
    const rule = allowDestination(rules.get(key(allow.app)), allow, hasPending);
    if (rule)
      void change({ op: "put", rule, expected_revision: allow.expectedRevision }).then(() =>
        setAllow(null)
      );
    else setAllow(null);
  };

  return (
    <section aria-label="Firewall Activity" className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold">Activity</h2>
        <ActivityActions hasEntries={view.entries.length > 0} />
      </div>
      {view.recovered && (
        <Notice kind="warning">
          Palladium started a new log after finding damage in the activity database.
        </Notice>
      )}
      <ActivityAvailability
        connectionsAvailable={status?.activity_connections_available !== false}
        allowedSupported={allowedSupported}
      />
      <ActivityOptions
        key={JSON.stringify(view.settings)}
        settings={view.settings}
        allowedSupported={allowedSupported}
      />
      <div className="flex flex-wrap gap-2">
        <select
          className="field max-w-40"
          aria-label="Filter Events"
          value={activeFilter}
          onChange={(event) => setFilter(event.target.value as Filter)}
        >
          {filters.map(([id, label]) => (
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
            onAllow={(destination) => setAllow({ ...destination, expectedRevision: revision })}
            canAllow={
              entry.kind === "blocked" && canAllowDestination(rules.get(key(entry.app)), hasPending)
            }
          />
        ))}
        {!rows.length && !selection?.problem && (
          <li className="hint px-3 py-3">
            {needsSearch && !selection ? "Searching Activity…" : "No matching activity."}
          </li>
        )}
      </ul>
      {allow && (
        <ConfirmDialog
          title={`Allow ${site(allow)}?`}
          description={`${isWindows ? allow.app : name(allow.app)} can reach this destination and any destinations already allowed by its site rule.`}
          action="Allow Destination"
          isLocked={isBusy}
          onClose={() => setAllow(null)}
          onConfirm={allowTarget}
        />
      )}
    </section>
  );
}

function editScope(revision: string | undefined, pending: number | undefined, isWindows: boolean) {
  return {
    revision: isWindows ? undefined : revision,
    hasPending: pending !== undefined || (!isWindows && !revision),
  };
}

function ActivityUnavailable({ problem, canRetry }: { problem?: string; canRetry: boolean }) {
  const { refresh, isBusy } = useFirewall();
  return (
    <Notice kind={problem ? "warning" : "info"}>
      {problem ?? "Activity is available while the firewall service is running."}
      {canRetry && (
        <Button className="mt-1" variant="white" disabled={isBusy} onClick={() => void refresh()}>
          Retry Activity
        </Button>
      )}
    </Notice>
  );
}

function ActivityActions({ hasEntries }: { hasEntries: boolean }) {
  const { refresh, isBusy, change } = useFirewall();
  const [clearing, setClearing] = useState(false);
  return (
    <div className="flex flex-wrap gap-2">
      <Button variant="white" disabled={isBusy} onClick={() => void refresh()}>
        Refresh
      </Button>
      <Button variant="white" disabled={isBusy || !hasEntries} onClick={() => setClearing(true)}>
        Clear Activity
      </Button>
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
    </div>
  );
}

function activityMatch(filter: Filter, needle: string, name: (app: string) => string) {
  const search = needle.toLowerCase();
  return (entry: FirewallEntry) => {
    if (filter !== "all" && entry.kind !== filter) return false;
    const target = entry.kind === "change" ? "" : `${entry.domain ?? ""} ${entry.destination}`;
    return `${eventLabel(entry, name)} ${target}`.toLowerCase().includes(search);
  };
}

function allowDestination(
  rule: FirewallRule | undefined,
  target: Destination,
  hasPending: boolean
): FirewallRule | null {
  if (!canAllowDestination(rule, hasPending)) return null;
  const sites = [...new Set([...(rule.sites ?? []), site(target)])];
  return { ...rule, mode: "limit", sites };
}

function canAllowDestination(
  rule: FirewallRule | undefined,
  hasPending: boolean
): rule is FirewallRule {
  return !hasPending && (rule?.mode === "block" || rule?.mode === "limit");
}

function ActivityAvailability({
  connectionsAvailable,
  allowedSupported,
}: {
  connectionsAvailable: boolean;
  allowedSupported: boolean;
}) {
  if (!connectionsAvailable) {
    return (
      <Notice kind="info">
        Windows is not reporting new connection events. Changes still appear here.
      </Notice>
    );
  }
  if (!allowedSupported)
    return <Notice kind="info">Windows is reporting blocked connections only.</Notice>;
  return null;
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

function ActivityOptions({
  settings,
  allowedSupported,
}: {
  settings: ActivitySettings;
  allowedSupported: boolean;
}) {
  const { change, isBusy } = useFirewall();
  const [days, setDays] = useState(String(settings.retention_days));
  const [allowed, setAllowed] = useState(settings.allowed);
  const recordsAllowed = allowed && allowedSupported;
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
            void change({
              op: "set_activity",
              settings: { allowed: recordsAllowed, retention_days: retention },
            });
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
        {allowedSupported && (
          <label className="flex items-center gap-2 py-2 text-sm">
            <input
              type="checkbox"
              checked={!allowed}
              onChange={(event) => setAllowed(!event.target.checked)}
            />
            Blocked Only
          </label>
        )}
        <Button
          type="submit"
          disabled={
            !valid ||
            isBusy ||
            (retention === settings.retention_days && recordsAllowed === settings.allowed)
          }
        >
          Save
        </Button>
      </form>
    </details>
  );
}
