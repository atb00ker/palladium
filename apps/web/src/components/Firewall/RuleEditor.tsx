import Button from "@web/components/Button/Button";
import { ConfirmDialog } from "@web/components/Dialog/ConfirmDialog";
import { type FirewallMode, type FirewallRule, useFirewall } from "@web/state/FirewallProvider";
import { useState } from "react";

export const MODES: Record<FirewallMode, string> = {
  allow: "Allow Everything",
  block: "Block Everything",
  limit: "Only These Sites",
};

export default function RuleEditor({
  app,
  name,
  rule,
}: {
  app: string;
  name: string;
  rule?: FirewallRule;
}) {
  const { change, isBusy } = useFirewall();
  const [mode, setMode] = useState(rule?.mode ?? "allow");
  const [sites, setSites] = useState(rule?.sites?.join("\n") ?? "");
  const [review, setReview] = useState<FirewallRule | null>(null);
  const addresses = Array.from(new Set(sites.split(/[\s,]+/).filter(Boolean)));
  const changed =
    mode !== (rule?.mode ?? "allow") ||
    (mode === "limit" && addresses.join(",") !== (rule?.sites ?? []).join(","));
  return (
    <form
      className="card flex flex-col gap-3"
      onSubmit={(event) => {
        event.preventDefault();
        setReview({ ...rule, app, mode, sites: mode === "limit" ? addresses : [] });
      }}
    >
      <label className="flex flex-col gap-1">
        <span className="font-medium">Internet Access</span>
        <select
          className="field max-w-sm"
          value={mode}
          disabled={isBusy}
          onChange={(event) => setMode(event.target.value as FirewallMode)}
        >
          {Object.entries(MODES).map(([key, title]) => (
            <option key={key} value={key}>
              {title}
            </option>
          ))}
        </select>
      </label>
      {mode === "limit" && (
        <label className="flex flex-col gap-1">
          <span className="font-medium">Sites and IP Ranges</span>
          <textarea
            className="field max-w-lg"
            placeholder="example.com"
            value={sites}
            rows={4}
            maxLength={8192}
            required
            disabled={isBusy}
            onChange={(event) => setSites(event.target.value)}
          />
          <span className="hint">
            Enter one per line. A site can share an address with other sites.
          </span>
        </label>
      )}
      <p className="hint">Local and private network access stays available.</p>
      <Button
        type="submit"
        className="self-start"
        disabled={isBusy || !changed || (mode === "limit" && !addresses.length)}
      >
        Review Change
      </Button>
      {review && (
        <ConfirmDialog
          title={`Change Internet Access for ${name}?`}
          description={
            review.sites?.length
              ? `${MODES[review.mode]} · ${review.sites.join(", ")}`
              : MODES[review.mode]
          }
          action="Apply Rule"
          isLocked={isBusy}
          onClose={() => setReview(null)}
          onConfirm={() => {
            void change({ op: "put", rule: review }).then(() => setReview(null));
          }}
        />
      )}
    </form>
  );
}
