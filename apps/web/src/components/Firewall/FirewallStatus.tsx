import Button from "@web/components/Button/Button";
import { ConfirmDialog } from "@web/components/Dialog/ConfirmDialog";
import { Notice } from "@web/components/Layout/Notice";
import { useFirewall } from "@web/state/FirewallProvider";
import { useEffect, useState } from "react";

export function FirewallStatus({ controls = false }: { controls?: boolean }) {
  const { snapshot, refresh, problem, isBusy, change } = useFirewall();
  const [disabling, setDisabling] = useState(false);
  useEffect(() => {
    void refresh();
  }, [refresh]);
  if (!snapshot) {
    return problem ? (
      <Notice kind="error">{problem}</Notice>
    ) : (
      <p className="hint">Checking firewall…</p>
    );
  }
  const { status } = snapshot;
  const on = status.kind === "available" && status.on;
  return (
    <div className="flex flex-col gap-3">
      {problem && <Notice kind="error">{problem}</Notice>}
      <ServiceNotice kind={status.kind} />
      {status.kind === "available" && status.damaged && (
        <Notice kind="warning">
          Using the last saved copy of the rules. Check your rules before saving.
        </Notice>
      )}
      {status.kind === "available" && status.pending !== undefined && (
        <Notice kind="warning">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>Confirm the remote change before it rolls back.</span>
            <Button disabled={isBusy} onClick={() => void change({ op: "confirm" })}>
              Keep Change
            </Button>
          </div>
        </Notice>
      )}
      {(status.kind === "stopped" || status.kind === "available") && (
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
              disabled={isBusy}
              onClick={() => (on ? setDisabling(true) : void change({ op: "enable" }))}
            >
              {on ? "Turn Off" : "Turn On"}
            </Button>
          )}
        </div>
      )}
      {disabling && (
        <ConfirmDialog
          action="Turn Off"
          title="Turn Off the Firewall?"
          description="Applications can connect again. Your saved firewall rules will be used when you turn it back on."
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

function ServiceNotice({ kind }: { kind: string }) {
  if (kind !== "unavailable" && kind !== "offline" && kind !== "permission") return null;
  return (
    <Notice kind={kind === "unavailable" ? "info" : "warning"}>{SERVICE_MESSAGES[kind]}</Notice>
  );
}
