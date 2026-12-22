import { CommandText } from "@web/components/Layout/CommandText";
import { Notice } from "@web/components/Layout/Notice";
import type { FC } from "react";

export const LogHelp: FC = () => (
  <Notice kind="info" title="Palladium May Not Read the System Log">
    <p>
      What was blocked is written there. Your administrator can let your account read it with this
      command. Sign out and in again afterwards. Your account can then read the messages of every
      program on this machine, not only these.
    </p>
    <CommandText>{'sudo usermod -aG systemd-journal "$USER"'}</CommandText>
  </Notice>
);
