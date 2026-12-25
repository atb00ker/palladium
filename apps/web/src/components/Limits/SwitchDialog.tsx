import { type Activity, api, failureText, isCancelled, type Mode, type Profile } from "@web/api";
import Button from "@web/components/Button/Button";
import { Dialog } from "@web/components/Dialog/Dialog";
import { Notice } from "@web/components/Layout/Notice";
import { CheckNotice, type CheckState, switchOutcome } from "@web/components/Rules/CheckNotice";
import path from "@web/routes/path";
import { switchRequest } from "@web/rules/limits";
import { visiblePath } from "@web/rules/names";
import { useActivity } from "@web/state/ActivityProvider";
import { useProfiles } from "@web/state/ProfilesProvider";
import { type FC, useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";

const TEXTS: Record<Mode, { title: string; text: string; action: string }> = {
  enforce: {
    title: "Turn Limits On for",
    text: "The app can then only do what its rules allow. Blocked Actions shows denials from the system log. You can go back at any time.",
    action: "Turn Limits On",
  },
  watch: {
    title: "Only Watch",
    text: "AppArmor records access the rules do not allow. Explicit blocks can still apply. Review Blocked Actions before turning the limits on.",
    action: "Only Watch",
  },
  off: {
    title: "Turn Limits Off for",
    text: "This app stops using this profile. Turning limits on again reuses your saved rules.",
    action: "Turn Limits Off",
  },
};

type SwitchDialogProps = {
  profile: Profile;
  /** What a person calls the app. */
  title: string;
  programPath: string;
  mode: Mode;
  onClose: () => void;
};

export const SwitchDialog: FC<SwitchDialogProps> = ({
  profile,
  title,
  programPath,
  mode,
  onClose,
}) => {
  const { isPractice, isApplying, switchApp } = useProfiles();
  const { activity } = useActivity();
  const [check, setCheck] = useState<CheckState>({ state: "running" });
  const [failure, setFailure] = useState<{ isCancelled: boolean; text: string } | null>(null);
  const text = TEXTS[mode];
  const missed =
    mode === "enforce"
      ? (activity?.blocked ?? []).filter(
          (item) => item.filename === profile.filename && item.was_allowed
        )
      : [];

  const runCheck = useCallback(async () => {
    setCheck({ state: "running" });
    try {
      if (!isPractice) await api.checkSwitch(switchRequest(profile, mode));
      setCheck({ state: "passed" });
    } catch (error) {
      setCheck({ state: "failed", reason: failureText(error) });
    }
  }, [isPractice, profile, mode]);

  useEffect(() => {
    runCheck();
  }, [runCheck]);

  const apply = async () => {
    setFailure(null);
    try {
      await switchApp(profile, mode);
      onClose();
    } catch (error) {
      setFailure({ isCancelled: isCancelled(error), text: failureText(error) });
    }
  };

  return (
    <Dialog
      title={`${text.title} ${title}?`}
      isLocked={isApplying}
      onClose={onClose}
      footer={
        <>
          {isApplying && (
            <p role="status" className="hint mr-auto">
              Waiting for administrator authorization.
            </p>
          )}
          <Button variant="white" onClick={onClose} disabled={isApplying}>
            Leave as It Is
          </Button>
          <Button
            variant={mode === "enforce" ? "blue" : "red"}
            onClick={apply}
            disabled={check.state !== "passed" || isApplying}
          >
            {text.action}
          </Button>
        </>
      }
    >
      <p className="hint break-all">{programPath}</p>
      <p className="text-sm">{text.text}</p>
      {mode === "enforce" && <EnforceLogWarning activity={activity} onClose={onClose} />}
      {missed.length > 0 && (
        <Notice kind="warning" title="This Will Be Blocked">
          <p>The app did this in the last day, and its rules do not allow it.</p>
          <ul className="list-disc pl-4">
            {missed.slice(0, 5).map((item) => (
              <li key={item.title} className="[overflow-wrap:anywhere]">
                Tried to {visiblePath(item.title)}
              </li>
            ))}
          </ul>
          {missed.length > 5 && <p>And {missed.length - 5} more.</p>}
        </Notice>
      )}
      {!isPractice && !failure && (
        <CheckNotice check={check} outcome={switchOutcome(mode)} onRetry={runCheck} />
      )}
      {failure && (
        <Notice kind={failure.isCancelled ? "info" : "error"}>
          <p>{failure.text}</p>
        </Notice>
      )}
    </Dialog>
  );
};

export const EnforceLogWarning: FC<{ activity: Activity | null; onClose: () => void }> = ({
  activity,
  onClose,
}) => {
  if (activity?.blocked && !activity.log_problem) return null;
  return (
    <Notice kind="warning" title="Blocked Actions May Be Missing">
      <p>
        The audit history is unavailable or incomplete. Turning limits on may stop actions you have
        not seen here.
      </p>
      <Link to={path.blocked} onClick={onClose} className="font-medium underline">
        See System Log Help
      </Link>
    </Notice>
  );
};
