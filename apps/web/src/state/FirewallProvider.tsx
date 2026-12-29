import { invoke } from "@tauri-apps/api/core";
import { failureText } from "@web/api";
import { createContext, type ReactNode, useCallback, useContext, useRef, useState } from "react";

export type FirewallMode = "allow" | "block" | "limit" | "except";
export type FirewallRule = {
  app: string;
  mode: FirewallMode;
  sites?: string[];
  networks?: { wifi: boolean; mobile: boolean };
  skip_exit?: boolean;
};
type ConnectionEntry = { app: string; destination: string; domain?: string };
type ActivityChange = "network" | "vpn_up" | "vpn_down" | "rules" | "firewall_on" | "firewall_off";
export type FirewallEntry = { count: number; last: number; first: number } & (
  | ({ kind: "allowed" } & ConnectionEntry)
  | ({ kind: "blocked"; reason: "app" | "network" | "sites" | "except" } & ConnectionEntry)
  | { kind: "change"; change: ActivityChange }
);
export type ActivitySettings = { retention_days: number; allowed: boolean };
export type ActivityView = {
  entries: FirewallEntry[];
  settings: ActivitySettings;
  recovered: boolean;
};
type ActivityFilter = { kind?: FirewallEntry["kind"]; search?: string };
export type FirewallStatusView =
  | {
      kind: "available";
      on: boolean;
      enforcing: boolean;
      pending?: number;
      policy_version?: 1 | 2;
      saved_policy_version?: 1 | 2;
      can_change_scope?: boolean;
      rules_revision?: string;
      pending_revision?: string;
      damaged?: string;
      activity_allowed_supported?: boolean;
      activity_connections_available?: boolean;
    }
  | { kind: "unavailable" | "stopped" | "permission" | "offline" };
export type FirewallSnapshot = {
  status: FirewallStatusView;
  rules: FirewallRule[];
  activity: ActivityView | null;
  activity_problem?: string;
  desktop_trial?: { session: string; revision: string };
};

type Operation =
  | { op: "put"; rule: FirewallRule; expected_revision?: string }
  | { op: "remove"; app: string }
  | { op: "set_activity"; settings: ActivitySettings }
  | { op: "finish_trial"; session: string; revision: string; keep: boolean }
  | { op: "enable" | "disable" | "confirm" | "clear_activity" };

type FirewallContextValue = {
  snapshot: FirewallSnapshot | null;
  isBusy: boolean;
  problem: string | null;
  refresh: () => Promise<void>;
  change: (operation: Operation) => Promise<boolean>;
  update: (request: () => Promise<FirewallSnapshot | null>) => Promise<FirewallSnapshot | null>;
  readActivity: (filter: ActivityFilter) => Promise<ActivityView | null>;
  isPractice: boolean;
};

const example: FirewallSnapshot = {
  status: {
    kind: "available",
    on: true,
    enforcing: true,
    policy_version: 1,
    rules_revision: "practice",
  },
  rules: [{ app: "org.mozilla.firefox", mode: "block" }],
  activity: {
    entries: [
      {
        kind: "blocked",
        app: "org.mozilla.firefox",
        destination: "192.0.2.1",
        domain: "example.com",
        reason: "app",
        count: 1,
        first: 0,
        last: 0,
      },
    ],
    settings: { retention_days: 7, allowed: true },
    recovered: false,
  },
};

const FirewallContext = createContext<FirewallContextValue | null>(null);

export function FirewallProvider({
  children,
  isPractice = false,
}: {
  children: ReactNode;
  isPractice?: boolean;
}) {
  const [snapshot, setSnapshot] = useState<FirewallSnapshot | null>(null);
  const [practice, setPractice] = useState(example);
  const [problem, setProblem] = useState<string | null>(null);
  const [isBusy, setBusy] = useState(false);
  const pending = useRef(false);
  const view = useRef(0);

  const refresh = useCallback(async () => {
    if (isPractice || pending.current) return;
    const generation = ++view.current;
    try {
      const current = await invoke<FirewallSnapshot>("firewall_snapshot");
      if (view.current === generation) {
        setSnapshot((previous) => {
          const trial = previous?.desktop_trial;
          return trial &&
            current.status.kind === "available" &&
            current.status.pending_revision === trial.revision
            ? { ...current, desktop_trial: trial }
            : current;
        });
        setProblem(null);
      }
    } catch (error) {
      if (view.current === generation) setProblem(failureText(error));
    }
  }, [isPractice]);

  const readActivity = useCallback(
    async (filter: ActivityFilter) =>
      isPractice ? null : invoke<ActivityView>("firewall_activity", { filter }),
    [isPractice]
  );

  const change = async (operation: Operation) => {
    if (isPractice) {
      setPractice((current) => updateExample(current, operation));
      return true;
    }
    return (
      (await update(() => invoke<FirewallSnapshot>("firewall_change", { operation }))) !== null
    );
  };

  const update = async (request: () => Promise<FirewallSnapshot | null>) => {
    if (pending.current || isPractice) return null;
    pending.current = true;
    setBusy(true);
    ++view.current;
    try {
      const current = await request();
      if (current) {
        setSnapshot(current);
        setProblem(null);
      }
      return current;
    } catch (error) {
      setProblem(failureText(error));
      return null;
    } finally {
      pending.current = false;
      setBusy(false);
    }
  };

  return (
    <FirewallContext.Provider
      value={{
        snapshot: isPractice ? practice : snapshot,
        problem: isPractice ? null : problem,
        isBusy,
        refresh,
        change,
        update,
        readActivity,
        isPractice,
      }}
    >
      {children}
    </FirewallContext.Provider>
  );
}

function updateExample(current: FirewallSnapshot, operation: Operation): FirewallSnapshot {
  switch (operation.op) {
    case "put": {
      const rules = current.rules.filter(({ app }) => app !== operation.rule.app);
      return { ...current, rules: [...rules, operation.rule] };
    }
    case "remove":
      return { ...current, rules: current.rules.filter(({ app }) => app !== operation.app) };
    case "set_activity": {
      if (!current.activity) return current;
      const { settings } = operation;
      const entries = current.activity.entries.filter(
        (entry) => settings.allowed || entry.kind !== "allowed"
      );
      return { ...current, activity: { ...current.activity, settings, entries } };
    }
    case "clear_activity":
      return current.activity
        ? { ...current, activity: { ...current.activity, entries: [] } }
        : current;
    default: {
      const on = operation.op !== "disable";
      return { ...current, status: { ...example.status, kind: "available", on, enforcing: on } };
    }
  }
}

export function useFirewall() {
  const context = useContext(FirewallContext);
  if (!context) throw new Error("FirewallProvider is required.");
  return context;
}
