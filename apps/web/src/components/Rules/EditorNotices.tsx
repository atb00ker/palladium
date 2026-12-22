import { Notice } from "@web/components/Layout/Notice";
import path from "@web/routes/path";
import type { FC } from "react";
import { Link } from "react-router-dom";

type EditorNoticesProps = {
  /** Why the rules cannot be changed. */
  problem: string | null;
  /** Someone else changed the profile after the pending changes were started. */
  hasMoved: boolean;
  isApplied: boolean;
  isPractice: boolean;
};

export const EditorNotices: FC<EditorNoticesProps> = ({
  problem,
  hasMoved,
  isApplied,
  isPractice,
}) => (
  <>
    {problem && (
      <Notice kind="warning" title="Read Only">
        <p>{problem}</p>
        <Link to={path.system} className="font-medium underline">
          What You Can Do
        </Link>
      </Notice>
    )}
    {hasMoved && (
      <Notice kind="warning" title="This Profile Changed on Disk">
        <p>
          Another edit was made after you started. Discard your pending changes to continue from the
          current rules.
        </p>
      </Notice>
    )}
    {isApplied && (
      <Notice kind="success" title={isPractice ? "Practice Changes Applied" : "Changes Applied"}>
        <p>
          {isPractice
            ? "The example was updated. Nothing on this machine changed."
            : "AppArmor reloaded the profile. Restart the app if it still behaves as before."}
        </p>
      </Notice>
    )}
  </>
);
