import { BlockedList } from "@web/components/Blocked/BlockedList";
import { LogHelp } from "@web/components/Blocked/LogHelp";
import { useActivity } from "@web/state/ActivityProvider";
import type { FC } from "react";

type BlockedTabProps = {
  /** What a person calls the app. */
  title: string;
  filename: string;
};

export const BlockedTab: FC<BlockedTabProps> = ({ title, filename }) => {
  const { activity } = useActivity();
  const items = activity?.blocked?.filter((item) => item.filename === filename);
  const problem = activity?.log_problem;
  return (
    <div className="page-body">
      <p className="hint">
        Actions this application’s rules blocked in the last day, including actions they would have
        blocked in Watch Only mode.
      </p>
      {!activity && <p className="hint">Reading the system log.</p>}
      {problem && <LogHelp problem={problem} />}
      {items && items.length > 0 && <BlockedList title={title} items={items} />}
      {!problem && items?.length === 0 && (
        <p className="row-list px-4 py-10 text-center font-medium text-sm">Nothing Was Blocked</p>
      )}
    </div>
  );
};
