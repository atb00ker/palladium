import type { Mode, Status } from "@web/api";
import { Notice } from "@web/components/Layout/Notice";
import type { FC } from "react";

export type CheckState =
  { state: "running" } | { state: "passed" } | { state: "failed"; reason: string };

type CheckNoticeProps = {
  check: CheckState;
  outcome: string;
  onRetry: () => void;
};

/** What the installed parser says about a change that is not loaded yet. */
export const CheckNotice: FC<CheckNoticeProps> = ({ check, outcome, onRetry }) => {
  if (check.state === "running") {
    return <Notice kind="info">Checking the change with AppArmor. Nothing is applied yet.</Notice>;
  }
  if (check.state === "passed") {
    return (
      <Notice kind="success" title="AppArmor Accepts This Change">
        <p>Applying asks for administrator authorization. {outcome}</p>
      </Notice>
    );
  }
  return (
    <Notice kind="error" title="This Change Cannot Be Applied">
      <p>{check.reason}</p>
      <button type="button" className="font-medium underline" onClick={onRetry}>
        Check Again
      </button>
    </Notice>
  );
};

const SWITCH_OUTCOMES: Record<Mode, string> = {
  enforce:
    "AppArmor loads the saved limits. Restart any running copies that started without a profile.",
  watch: "AppArmor loads the profile in Watch Only mode. Explicit blocks can still apply.",
  off: "AppArmor unloads the profile. Palladium keeps the rules for when you turn limits on again.",
};

export function switchOutcome(mode: Mode): string {
  return SWITCH_OUTCOMES[mode];
}

export function editOutcome(status: Status | null): string {
  if (status === "off") return "The rules are saved for when you turn limits on again.";
  if (status === "watching") return SWITCH_OUTCOMES.watch;
  if (status !== "on")
    return "AppArmor checks the current profile state when applying these rules.";
  return "AppArmor reloads the updated profile. Restart any running copies that started without a profile.";
}
