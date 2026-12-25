import { Notice } from "@web/components/Layout/Notice";
import { profileTitle } from "@web/rules/names";
import { useActivity } from "@web/state/ActivityProvider";
import { useProfiles } from "@web/state/ProfilesProvider";
import type { FC } from "react";

type RestartNoticeProps = {
  /** Looks at one app only. */
  filename?: string;
};

/** Names the running apps that do not follow their rules yet. */
export const RestartNotice: FC<RestartNoticeProps> = ({ filename }) => {
  const { activity } = useActivity();
  const { overview } = useProfiles();
  const names =
    overview?.profiles
      .filter((profile) => activity?.restart.includes(profile.filename))
      .filter((profile) => !filename || profile.filename === filename)
      .map((profile) => profileTitle(overview, profile)) ?? [];
  if (names.length === 0) return null;
  return (
    <Notice kind="warning" title={`Restart ${names.join(", ")}`}>
      <p>
        {names.length === 1 ? "This application was" : "These applications were"} open before the
        rules were turned on. Close and open again to put the rules into effect.
      </p>
    </Notice>
  );
};
