import { invoke } from "@tauri-apps/api/core";
import { failureText } from "@web/api";
import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Notice } from "@web/components/Layout/Notice";
import { type FirewallMode, useFirewall } from "@web/state/FirewallProvider";
import { useEffect, useState } from "react";

type Preview = {
  expected_revision: string;
  policy_version: 1 | 2;
  application_changes: {
    application: string;
    before: Decision;
    after: Decision;
  }[];
};

type Decision = {
  private_mode: FirewallMode;
  dns: { address: string; allowed: boolean }[];
};

const PRIVATE_ACCESS: Record<FirewallMode, string> = {
  allow: "All private destinations",
  block: "No private destinations",
  limit: "Only listed destinations",
  except: "All except listed destinations",
};

type Trial = {
  session: string;
  pending: { revision: string; deadline: string };
};

export function NetworkScope({ names }: { names: Map<string, string> }) {
  const { snapshot, refresh, change, isBusy } = useFirewall();
  const [preview, setPreview] = useState<Preview | null>(null);
  const [trial, setTrial] = useState<Trial | null>(null);
  const [working, setWorking] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const status = snapshot?.status.kind === "available" ? snapshot.status : undefined;
  const version = status?.policy_version;

  useEffect(() => {
    if (!trial) return;
    const remaining = Date.parse(trial.pending.deadline) - Date.now();
    const timer = window.setTimeout(
      () => {
        setTrial(null);
        void refresh();
      },
      Math.max(remaining + 1000, 0)
    );
    return () => window.clearTimeout(timer);
  }, [trial, refresh]);

  if (!version || !status?.can_change_scope) return null;

  const review = async () => {
    setWorking(true);
    setProblem(null);
    try {
      setPreview(
        await invoke<Preview>("firewall_change", { operation: { op: "preview_network_scope" } })
      );
    } catch (error) {
      setProblem(failureText(error));
    } finally {
      setWorking(false);
    }
  };

  const start = async () => {
    if (!preview) return;
    setWorking(true);
    setProblem(null);
    try {
      const current = await invoke<Trial>("firewall_change", {
        operation: {
          op: "try_network_scope",
          expected_revision: preview.expected_revision,
          version: preview.policy_version,
        },
      });
      setPreview(null);
      setTrial(current);
      await refresh();
    } catch (error) {
      setPreview(null);
      setProblem(failureText(error));
    } finally {
      setWorking(false);
    }
  };

  const finish = async (keep: boolean) => {
    if (!trial) return;
    const done = await change({
      op: "finish_trial",
      session: trial.session,
      revision: trial.pending.revision,
      keep,
    });
    if (done) setTrial(null);
  };

  return (
    <section aria-label="Network scope" className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="hint">
          Network rules apply to{" "}
          {version === 2 ? "private and public destinations" : "public destinations (legacy)"}.
        </p>
        <Button
          variant="white"
          disabled={working || isBusy || status?.pending !== undefined}
          onClick={() => void review()}
        >
          Change Network Scope
        </Button>
      </div>
      {problem && <Notice kind="error">{problem}</Notice>}
      {preview && (
        <Dialog
          title={
            preview.policy_version === 2
              ? "Apply Rules to Private Networks?"
              : "Return to Legacy Network Rules?"
          }
          onClose={() => setPreview(null)}
          isLocked={working}
          className="max-w-lg"
          footer={
            <>
              <Button variant="white" disabled={working} onClick={() => setPreview(null)}>
                Cancel
              </Button>
              <Button disabled={working} onClick={() => void start()}>
                Try This Scope
              </Button>
            </>
          }
        >
          <ScopePreview preview={preview} names={names} />
        </Dialog>
      )}
      {trial && (
        <Dialog
          title="Keep This Network Scope?"
          onClose={() => void finish(false)}
          isLocked={isBusy}
          className="max-w-md"
          footer={
            <>
              <Button variant="white" disabled={isBusy} onClick={() => void finish(false)}>
                Restore Previous Scope
              </Button>
              <Button disabled={isBusy} onClick={() => void finish(true)}>
                Keep Scope
              </Button>
            </>
          }
        >
          <p className="text-sm">
            Test your connection now. Palladium restores the previous scope unless you keep this
            change.
          </p>
        </Dialog>
      )}
    </section>
  );
}

function ScopePreview({ preview, names }: { preview: Preview; names: Map<string, string> }) {
  const changes = preview.application_changes ?? [];
  if (!changes.length) return <p className="text-sm">No saved application restrictions change.</p>;
  return (
    <ul className="row-list max-h-56 overflow-y-auto" aria-label="Application decisions">
      {changes.map(({ application, before, after }) => (
        <li key={application} className="flex flex-col gap-1 py-2">
          <span className="font-medium [overflow-wrap:anywhere]">
            {names.get(application) ?? application}
          </span>
          <p className="text-sm">
            {PRIVATE_ACCESS[before.private_mode]} → {PRIVATE_ACCESS[after.private_mode]}
          </p>
          {after.dns.length > 0 && (
            <p className="hint">
              DNS:{" "}
              {after.dns
                .map(({ address, allowed }) => `${address} ${allowed ? "allowed" : "blocked"}`)
                .join(", ")}
              .
            </p>
          )}
        </li>
      ))}
    </ul>
  );
}
