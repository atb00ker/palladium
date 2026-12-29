import { invoke } from "@tauri-apps/api/core";
import { failureText, isCancelled } from "@web/api";
import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Notice } from "@web/components/Layout/Notice";
import { type FirewallSnapshot, useFirewall } from "@web/state/FirewallProvider";
import { useId, useState } from "react";

export function WindowsActions({ select }: { select: (app: string) => void }) {
  const { snapshot, isBusy, update } = useFirewall();
  const [dialog, setDialog] = useState(false);
  const [working, setWorking] = useState(false);
  const [notice, setNotice] = useState<{ kind: "success" | "error"; text: string }>();
  const status = snapshot?.status;
  if (status?.kind !== "available") return null;

  const pending = status.pending !== undefined;
  const disabled = isBusy || working;
  const pick = async () => {
    setWorking(true);
    setNotice(undefined);
    try {
      const app = await invoke<string | null>("firewall_pick_executable");
      if (app) select(app);
    } catch (error) {
      if (!isCancelled(error)) setNotice({ kind: "error", text: failureText(error) });
    } finally {
      setWorking(false);
    }
  };

  const exportRules = async () => {
    setWorking(true);
    setNotice(undefined);
    try {
      if (await invoke<boolean>("firewall_export_rules")) {
        setNotice({ kind: "success", text: "Rules exported." });
      }
    } catch (error) {
      if (!isCancelled(error)) setNotice({ kind: "error", text: failureText(error) });
    } finally {
      setWorking(false);
    }
  };

  const importRules = async () => {
    setNotice(undefined);
    const result = await update(() => invoke<FirewallSnapshot | null>("firewall_import_rules"));
    if (!result) return;
    select("");
    if (result.status.kind === "available" && result.status.pending === undefined) {
      setNotice({ kind: "success", text: "Rules imported." });
    }
  };

  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-2">
          <Button disabled={disabled || pending} onClick={() => void pick()}>
            Choose Executable
          </Button>
          <Button variant="white" disabled={disabled || pending} onClick={() => setDialog(true)}>
            Add Packaged App
          </Button>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button variant="white" disabled={disabled} onClick={() => void exportRules()}>
            Export Rules
          </Button>
          <Button variant="white" disabled={disabled || pending} onClick={() => void importRules()}>
            Import Rules
          </Button>
        </div>
      </div>
      {notice && <Notice kind={notice.kind}>{notice.text}</Notice>}
      {dialog && (
        <PackageDialog
          onClose={() => setDialog(false)}
          onSelect={(app) => {
            select(app);
            setDialog(false);
          }}
        />
      )}
    </>
  );
}

function PackageDialog({
  onClose,
  onSelect,
}: {
  onClose: () => void;
  onSelect: (app: string) => void;
}) {
  const form = useId();
  const [name, setName] = useState("");
  const family = name.trim();
  const isValid = /^[a-z0-9][a-z0-9.-]{2,49}_[a-z0-9]{13}$/i.test(family);
  return (
    <Dialog
      title="Add Packaged App"
      onClose={onClose}
      footer={
        <>
          <Button variant="white" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" form={form} disabled={!isValid}>
            Choose App
          </Button>
        </>
      }
    >
      <form
        id={form}
        onSubmit={(event) => {
          event.preventDefault();
          if (isValid) onSelect(family);
        }}
      >
        <label className="flex flex-col gap-1">
          <span className="font-medium">Package Family Name</span>
          <input
            className="field"
            placeholder="Example.App_abcdefghijklm"
            required
            maxLength={64}
            value={name}
            onChange={(event) => setName(event.target.value)}
          />
        </label>
      </form>
    </Dialog>
  );
}
