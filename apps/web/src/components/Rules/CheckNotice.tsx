import { Notice } from "@web/components/Layout/Notice";
import type { FC } from "react";

export type CheckState =
  { state: "running" } | { state: "passed" } | { state: "failed"; reason: string };

type CheckNoticeProps = {
  check: CheckState;
  onRetry: () => void;
};

/** What the installed parser says about a change that is not loaded yet. */
export const CheckNotice: FC<CheckNoticeProps> = ({ check, onRetry }) => {
  if (check.state === "running") {
    return (
      <Notice kind="info">Checking the change with the AppArmor parser. Nothing is loaded.</Notice>
    );
  }
  if (check.state === "passed") {
    return (
      <Notice kind="success" title="The AppArmor Parser Accepts This Change">
        <p>
          Applying asks for an administrator password and reloads the profile from disk, including
          other administrator edits.
        </p>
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
