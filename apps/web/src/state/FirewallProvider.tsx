import { invoke } from "@tauri-apps/api/core";
import { failureText } from "@web/api";
import { useProfiles } from "@web/state/ProfilesProvider";
import { createContext, type ReactNode, useCallback, useContext, useRef, useState } from "react";

export type FirewallMode = "allow" | "block" | "limit";
export type FirewallRule = {
  app: string;
  mode: FirewallMode;
  sites?: string[];
  networks?: { wifi: boolean; mobile: boolean };
  skip_exit?: boolean;
};
export type FirewallEntry = {
  app: string;
  destination: string;
  domain?: string;
  reason: "app" | "network" | "sites";
  count: number;
  last: number;
};
type Status =
  | { kind: "available"; on: boolean; enforcing: boolean; pending?: number; damaged?: string }
  | { kind: "unavailable" | "stopped" | "permission" | "offline" };
type Snapshot = { status: Status; rules: FirewallRule[]; activity: FirewallEntry[] };

type Operation = { op: "put"; rule: FirewallRule } | { op: "enable" | "disable" | "confirm" };

type FirewallContextValue = {
  snapshot: Snapshot | null;
  isBusy: boolean;
  problem: string | null;
  refresh: () => Promise<void>;
  change: (operation: Operation) => Promise<boolean>;
};

const example: Snapshot = {
  status: { kind: "available", on: true, enforcing: true },
  rules: [{ app: "org.mozilla.firefox", mode: "block" }],
  activity: [
    {
      app: "org.mozilla.firefox",
      destination: "192.0.2.1",
      domain: "example.com",
      reason: "app",
      count: 1,
      last: 0,
    },
  ],
};

const FirewallContext = createContext<FirewallContextValue | null>(null);

export function FirewallProvider({ children }: { children: ReactNode }) {
  const { isPractice } = useProfiles();
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [practice, setPractice] = useState(example);
  const [problem, setProblem] = useState<string | null>(null);
  const [isBusy, setBusy] = useState(false);
  const pending = useRef(false);
  const view = useRef(0);

  const refresh = useCallback(async () => {
    if (isPractice || pending.current) return;
    const generation = ++view.current;
    try {
      const current = await invoke<Snapshot>("firewall_snapshot");
      if (view.current === generation) {
        setSnapshot(current);
        setProblem(null);
      }
    } catch (error) {
      if (view.current === generation) setProblem(failureText(error));
    }
  }, [isPractice]);

  const change = async (operation: Operation) => {
    if (pending.current) return false;
    if (isPractice) {
      setPractice((current) => {
        if (operation.op === "put") {
          const rules = current.rules.filter(({ app }) => app !== operation.rule.app);
          return { ...current, rules: [...rules, operation.rule] };
        }
        const on = operation.op !== "disable";
        return { ...current, status: { kind: "available", on, enforcing: on } };
      });
      return true;
    }
    pending.current = true;
    setBusy(true);
    ++view.current;
    try {
      setSnapshot(await invoke<Snapshot>("firewall_change", { operation }));
      setProblem(null);
      return true;
    } catch (error) {
      setProblem(failureText(error));
      return false;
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
      }}
    >
      {children}
    </FirewallContext.Provider>
  );
}

export function useFirewall() {
  const context = useContext(FirewallContext);
  if (!context) throw new Error("FirewallProvider is required.");
  return context;
}
