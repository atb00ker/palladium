import Button from "@web/components/Button/Button";
import { ConfirmDialog } from "@web/components/Dialog/ConfirmDialog";
import {
  type FirewallMode,
  type FirewallRule,
  type FirewallStatusView,
  useFirewall,
} from "@web/state/FirewallProvider";
import { useState } from "react";

export const MODES: Record<FirewallMode, string> = {
  allow: "Allow Everything",
  block: "Block Everything",
  limit: "Only These Sites",
  except: "Everything Except These Sites",
};

export default function RuleEditor({
  app,
  name,
  rule,
  isWindows = false,
  onRemove,
}: {
  app: string;
  name: string;
  rule?: FirewallRule;
  isWindows?: boolean;
  onRemove?: () => void;
}) {
  const { change, isBusy, snapshot } = useFirewall();
  const [mode, setMode] = useState(rule?.mode ?? "allow");
  const [sites, setSites] = useState(rule?.sites?.join("\n") ?? "");
  const [review, setReview] = useState<{
    rule: FirewallRule;
    expectedRevision?: string;
    accessLabel: string;
  } | null>(null);
  const { accessLabel, hint, pending, revision } = editorScope(snapshot?.status, isWindows);
  const isLocked = isBusy || pending;
  const addresses = Array.from(new Set(sites.split(/[\s,]+/).filter(Boolean)));
  const usesSites = mode === "limit" || mode === "except";
  const changed =
    (isWindows && !rule) ||
    mode !== (rule?.mode ?? "allow") ||
    (usesSites && addresses.join(",") !== (rule?.sites ?? []).join(","));
  const canReview = !isLocked && changed && (!usesSites || addresses.length > 0);
  return (
    <form
      className="card flex flex-col gap-3"
      onSubmit={(event) => {
        event.preventDefault();
        if (canReview) {
          setReview({
            rule: { ...rule, app, mode, sites: usesSites ? addresses : [] },
            expectedRevision: revision,
            accessLabel,
          });
        }
      }}
    >
      <label className="flex flex-col gap-1">
        <span className="font-medium">{accessLabel}</span>
        <select
          className="field max-w-sm"
          value={mode}
          disabled={isLocked}
          onChange={(event) => setMode(event.target.value as FirewallMode)}
        >
          {Object.entries(MODES)
            .filter(([key]) => !isWindows || key !== "except")
            .map(([key, title]) => (
              <option key={key} value={key}>
                {title}
              </option>
            ))}
        </select>
      </label>
      {usesSites && (
        <label className="flex flex-col gap-1">
          <span className="font-medium">Sites and IP Ranges</span>
          <textarea
            className="field max-w-lg"
            placeholder="example.com"
            value={sites}
            rows={4}
            maxLength={8192}
            required
            disabled={isLocked}
            onChange={(event) => setSites(event.target.value)}
          />
          <span className="hint">{sitesHint(mode, isWindows)}</span>
        </label>
      )}
      <p className="hint">{hint}</p>
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={!canReview}>
          Review Change
        </Button>
        {isWindows && rule && (
          <RemoveRule app={app} name={name} disabled={isLocked} onRemove={onRemove} />
        )}
      </div>
      {review && (
        <ConfirmDialog
          title={`Change ${review.accessLabel} for ${name}?`}
          description={[MODES[review.rule.mode], review.rule.sites?.join(", ")]
            .filter(Boolean)
            .join(" · ")}
          action="Apply Rule"
          isLocked={isBusy}
          onClose={() => setReview(null)}
          onConfirm={() => {
            void change({
              op: "put",
              rule: review.rule,
              expected_revision: review.expectedRevision,
            }).then(() => setReview(null));
          }}
        />
      )}
    </form>
  );
}

function editorScope(status: FirewallStatusView | undefined, isWindows: boolean) {
  const available = status?.kind === "available" ? status : undefined;
  const privateRules = !isWindows && available?.policy_version === 2;
  const revision = isWindows ? undefined : available?.rules_revision;
  return {
    accessLabel: privateRules ? "Network Access" : "Internet Access",
    hint: scopeHint(privateRules, isWindows || Boolean(revision)),
    revision,
    pending: (!isWindows && !revision) || available?.pending !== undefined,
  };
}

function scopeHint(privateRules: boolean, known: boolean) {
  if (!known) return "Refresh to check the network scope before editing.";
  return privateRules
    ? "This rule applies to private and public destinations."
    : "Local and private network access stays available.";
}

function sitesHint(mode: FirewallMode, isWindows: boolean) {
  if (isWindows)
    return "Enter one domain, IP address, or CIDR range per line. Sites sharing an IP address can share access.";
  return mode === "limit"
    ? "Enter one per line. If the firewall cannot read a site name, only listed IP ranges are allowed."
    : "Enter one per line. If the firewall cannot read a site name, only listed IP ranges are blocked.";
}

function RemoveRule({
  app,
  name,
  disabled,
  onRemove,
}: {
  app: string;
  name: string;
  disabled: boolean;
  onRemove?: () => void;
}) {
  const { isBusy, change } = useFirewall();
  const [removing, setRemoving] = useState(false);
  return (
    <>
      <Button variant="white" disabled={disabled} onClick={() => setRemoving(true)}>
        Remove Rule
      </Button>
      {removing && (
        <ConfirmDialog
          title={`Remove Firewall Rule for ${name}?`}
          description="Palladium will stop restricting this application’s internet access."
          action="Remove Rule"
          cancel="Cancel"
          isLocked={isBusy}
          onClose={() => setRemoving(false)}
          onConfirm={() => {
            void change({ op: "remove", app }).then((saved) => {
              setRemoving(false);
              if (saved) onRemove?.();
            });
          }}
        />
      )}
    </>
  );
}
