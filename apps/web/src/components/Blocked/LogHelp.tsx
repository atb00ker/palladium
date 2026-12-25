import { CommandText } from "@web/components/Layout/CommandText";
import { Notice } from "@web/components/Layout/Notice";
import type { FC } from "react";

const HELP: Record<LogProblem, { title: string; detail: string }> = {
  journal_unavailable: {
    title: "The System Journal Is Unavailable",
    detail:
      "The journal command failed or is unavailable. Ask your administrator where AppArmor records blocked actions on this machine.",
  },
  journal_unreadable: {
    title: "Palladium Could Not Read Kernel Messages",
    detail:
      "On a system with systemd, an administrator can give your account access to all journal messages with this command. Sign out and in after the change.",
  },
  audit_log_separate: {
    title: "Check the Audit Log",
    detail:
      "Auditd is running and the journal has no recent AppArmor messages. Ask your administrator to check the audit log, usually /var/log/audit/audit.log.",
  },
  activity_unavailable: {
    title: "Palladium Could Not Read Activity",
    detail: "Palladium could not get a response from the host. Return to this window to try again.",
  },
};

export const LogHelp: FC<{ problem: LogProblem }> = ({ problem }) => (
  <Notice kind="warning" title={HELP[problem].title}>
    <p>{HELP[problem].detail}</p>
    {problem === "journal_unreadable" && (
      <CommandText>{'sudo usermod -aG systemd-journal "$USER"'}</CommandText>
    )}
  </Notice>
);

import type { LogProblem } from "@web/api";
