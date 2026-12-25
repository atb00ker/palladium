import type { Profile } from "@web/api";
import { Notice } from "@web/components/Layout/Notice";
import type { FC } from "react";

/** Says what it means that the limits of an app are not on. */
export const LimitsNotice: FC<{ status: Profile["status"] }> = ({ status }) => {
  if (status === "watching") {
    return (
      <Notice kind="info" title="This App Is Only Watched">
        <p>
          Nothing is blocked. Use the app as usual, look under Blocked for what its rules would have
          stopped, and turn the limits on when that looks right.
        </p>
      </Notice>
    );
  }
  if (status === "off") {
    return (
      <Notice kind="warning" title="The Limits Are Off">
        <p>This app can do everything. Your rules are kept and wait until you turn them on.</p>
      </Notice>
    );
  }
  if (status === "unknown") {
    return (
      <Notice kind="warning" title="Limits Could Not Be Confirmed">
        <p>Palladium could not confirm what AppArmor is enforcing for this profile.</p>
      </Notice>
    );
  }
  if (status === "inactive") {
    return (
      <Notice kind="warning" title="The Rules Are Not Active">
        <p>
          The system does not follow what is saved for this app. Choose Limits On, Watch Only or Off
          to put it into effect.
        </p>
      </Notice>
    );
  }
  return null;
};
