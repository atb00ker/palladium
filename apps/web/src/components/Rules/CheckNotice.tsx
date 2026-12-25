import type { Mode, Status } from "@web/api";
import { Notice } from "@web/components/Layout/Notice";
import { InfoTip } from "@web/components/Learn/InfoTip";
import type { FC } from "react";
import { LuCircleCheck } from "react-icons/lu";

export type CheckState =
  { state: "running" } | { state: "passed" } | { state: "failed"; reason: string };

type CheckNoticeProps = {
  check: CheckState;
  outcome?: string;
  onRetry: () => void;
};

/** What the installed parser says about a change that is not loaded yet. */
export const CheckNotice: FC<CheckNoticeProps> = ({ check, outcome, onRetry }) => {
  if (check.state === "running") {
    return (
      <p role="status" className="hint">
        Checking with AppArmor…
      </p>
    );
  }
  if (check.state === "passed") {
    return (
      <div className="flex items-center justify-between gap-2">
        <p role="status" className="hint flex items-center gap-2">
          <LuCircleCheck aria-hidden className="text-green-700 dark:text-green-400" />
          AppArmor Accepts This Change
        </p>
        {outcome && (
          <InfoTip label="What Happens When You Apply" above>
            Applying asks for administrator authorization. {outcome}
          </InfoTip>
        )}
      </div>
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
