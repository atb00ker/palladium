import Button from "@web/components/Button/Button";
import { ConfirmDialog } from "@web/components/Dialog/ConfirmDialog";
import { Notice } from "@web/components/Layout/Notice";
import {
  type FirewallSnapshot,
  type FirewallStatusView,
  useFirewall,
} from "@web/state/FirewallProvider";
import { useEffect, useState } from "react";

export function FirewallStatus({
  controls = false,
  pendingNoticeOnly = false,
  isWindows = false,
}: {
  controls?: boolean;
  pendingNoticeOnly?: boolean;
  isWindows?: boolean;
}) {
  const { snapshot, refresh, problem, isBusy, change } = useFirewall();
  const available = snapshot?.status.kind === "available" ? snapshot.status : undefined;
  const pending = available?.pending;
  const scopeTrial = available?.policy_version !== available?.saved_policy_version;
  useRefreshStatus(pending, pendingNoticeOnly);
  if (pendingNoticeOnly) return <PendingRuleNotice snapshot={snapshot} problem={problem} />;
  if (!snapshot) {
    return problem ? (
      <Notice kind="error">
        {problem}
        {isWindows && <RetryButton refresh={refresh} />}
      </Notice>
    ) : (
      <p className="hint">Checking firewall…</p>
    );
  }
  const { status, desktop_trial: trial } = snapshot;
  const canKeep =
    isWindows ||
    (status.kind === "available" &&
      (!status.pending_revision || trial?.revision === status.pending_revision));
  const resolve = (keep: boolean) => {
    if (trial) return change({ op: "finish_trial", ...trial, keep });
    return change({ op: "confirm" });
  };
  return (
    <div className="flex flex-col gap-3">
      {problem && <Notice kind="error">{problem}</Notice>}
      <ServiceNotice kind={status.kind} isWindows={isWindows} refresh={refresh} />
      {status.kind === "available" && status.damaged && (
        <Notice kind="warning">
          Using the last saved copy of the rules. Check your rules before saving.
        </Notice>
      )}
      {pending !== undefined && !scopeTrial && (
        <Notice kind="warning">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>
              {isWindows
                ? "Confirm this change before it expires. Your current rules stay active until then."
                : "Confirm the remote change before it rolls back."}
            </span>
            <div className="flex flex-wrap gap-2">
              {trial && (
                <Button variant="white" disabled={isBusy} onClick={() => void resolve(false)}>
                  Restore Previous Rule
                </Button>
              )}
              {canKeep && (
                <Button disabled={isBusy} onClick={() => void resolve(true)}>
                  Keep Change
                </Button>
              )}
            </div>
          </div>
        </Notice>
      )}
      <FirewallSwitch status={status} isWindows={isWindows} controls={controls} />
    </div>
  );
}

function PendingRuleNotice({
  snapshot,
  problem,
}: {
  snapshot: FirewallSnapshot | null;
  problem: string | null;
}) {
  const status = snapshot?.status;
  const trial = snapshot?.desktop_trial;
  if (
    problem ||
    status?.kind !== "available" ||
    status.pending === undefined ||
    status.policy_version !== status.saved_policy_version ||
    !trial ||
    trial.revision !== status.pending_revision
  ) {
    return null;
  }
  return (
    <Notice kind="warning">
      Review the pending rule change in Applications before it rolls back.
    </Notice>
  );
}

function useRefreshStatus(pending: number | undefined, pendingNoticeOnly: boolean) {
  const { refresh, isBusy } = useFirewall();
  useEffect(() => {
    if (!pendingNoticeOnly) void refresh();
  }, [pendingNoticeOnly, refresh]);
  useEffect(() => {
    if (pending === undefined || isBusy) return;
    const timer = window.setTimeout(() => void refresh(), (pending + 1) * 1000);
    return () => window.clearTimeout(timer);
  }, [isBusy, pending, refresh]);
}

function FirewallSwitch({
  status,
  isWindows,
  controls,
}: {
  status: FirewallStatusView;
  isWindows: boolean;
  controls: boolean;
}) {
  const { isBusy, change } = useFirewall();
  const [disabling, setDisabling] = useState(false);
  if (status.kind !== "available" && status.kind !== "stopped") return null;
  const on = status.kind === "available" && status.on;
  const isPending =
    status.kind === "available" &&
    status.pending !== undefined &&
    (isWindows || status.policy_version !== status.saved_policy_version);
  const label = on ? "Turn Off" : "Turn On";
  return (
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div>
        <p className="font-medium">
          {on ? (status.enforcing ? "Firewall On" : "Enforcement Unavailable") : "Firewall Off"}
        </p>
        {!on && <p className="hint">Firewall rules are inactive while it is off.</p>}
      </div>
      {controls && (
        <Button
          variant={on ? "white" : undefined}
          disabled={isBusy || isPending}
          onClick={() => (on ? setDisabling(true) : void change({ op: "enable" }))}
        >
          {label}
        </Button>
      )}
      {disabling && (
        <ConfirmDialog
          action="Turn Off"
          title="Turn Off the Firewall?"
          description={
            isWindows
              ? "Palladium stops applying its internet access rules. Your rules are kept."
              : "Applications can connect again. Your saved firewall rules will be used when you turn it back on."
          }
          isLocked={isBusy}
          onClose={() => setDisabling(false)}
          onConfirm={() => {
            void change({ op: "disable" }).then(() => setDisabling(false));
          }}
        />
      )}
    </div>
  );
}

const SERVICE_MESSAGES = {
  unavailable:
    "Install Palladium’s native Debian or RPM package to add the firewall service. The AppImage and Flatpak can connect after the service is installed on the host.",
  offline: "The firewall service is offline. Active rules may still apply.",
  permission:
    "Ask an administrator to add your account to the palladium group, then sign in again.",
};

const WINDOWS_MESSAGES = {
  unavailable: "Install Palladium to add the firewall service.",
  offline: "The firewall service is offline. Saved rules may still apply.",
  permission: "Your Windows account cannot connect to the firewall service.",
};

function ServiceNotice({
  kind,
  isWindows,
  refresh,
}: {
  kind: string;
  isWindows: boolean;
  refresh: () => Promise<void>;
}) {
  if (kind !== "unavailable" && kind !== "offline" && kind !== "permission") return null;
  return (
    <Notice kind={kind === "unavailable" ? "info" : "warning"}>
      {isWindows ? WINDOWS_MESSAGES[kind] : SERVICE_MESSAGES[kind]}
      {isWindows && <RetryButton refresh={refresh} />}
    </Notice>
  );
}

function RetryButton({ refresh }: { refresh: () => Promise<void> }) {
  return (
    <Button className="mt-1" variant="white" onClick={() => void refresh()}>
      Retry
    </Button>
  );
}
