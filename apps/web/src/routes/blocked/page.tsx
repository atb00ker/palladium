import { AppInitial } from "@web/components/Apps/AppLink";
import { BlockedList } from "@web/components/Blocked/BlockedList";
import { LogHelp } from "@web/components/Blocked/LogHelp";
import { PageTitle } from "@web/components/Layout/PageTitle";
import { RestartNotice } from "@web/components/Limits/RestartNotice";
import { appPath } from "@web/routes/path";
import { type BlockedGroup, groupBlocked } from "@web/rules/blocked";
import { STATUS_LABELS } from "@web/rules/limits";
import { visiblePath } from "@web/rules/names";
import { useActivity } from "@web/state/ActivityProvider";
import { useProfiles } from "@web/state/ProfilesProvider";
import { type FC, useState } from "react";
import { LuCircleCheck } from "react-icons/lu";
import { Link } from "react-router-dom";

const BlockedPage: FC = () => {
  const { overview } = useProfiles();
  const { activity } = useActivity();
  if (!overview) return null;
  const blocked = activity?.blocked;
  const problem = activity?.log_problem;

  return (
    <div className="page-body">
      <PageTitle page="Blocked Actions" />
      <div>
        <h1 className="font-semibold text-xl">Blocked Actions</h1>
        <p className="hint max-w-2xl">
          Review actions from the last day. If an application fails, allow only the access it needs.
        </p>
        <p className="hint mt-1">The kernel can drop messages during bursts of activity.</p>
      </div>
      <RestartNotice />
      {!activity && <p className="hint">Reading the system log.</p>}
      {problem && <LogHelp problem={problem} />}
      {!problem && blocked?.length === 0 && (
        <section className="m-auto flex flex-col items-center gap-2 p-8 text-center">
          <LuCircleCheck aria-hidden className="size-10 text-green-600 dark:text-green-400" />
          <h2 className="font-semibold">Nothing Was Blocked</h2>
          <p className="hint max-w-sm">
            If an application still does not work, repeat what failed and come back to this window.
          </p>
        </section>
      )}
      {groupBlocked(overview, blocked ?? []).map((group) => (
        <Group
          key={group.key}
          group={group}
          status={overview.profiles.find((item) => item.filename === group.filename)?.status}
        />
      ))}
    </div>
  );
};

/** The rows of an app that are shown at first. */
const SHORT = 4;

type GroupProps = { group: BlockedGroup; status?: keyof typeof STATUS_LABELS | null };

const Group: FC<GroupProps> = ({ group, status }) => {
  const [isOpen, setOpen] = useState(false);
  const { title, filename, items } = group;
  return (
    <section aria-label={title} className="flex flex-col gap-2">
      <h2 className="flex items-center gap-2 font-semibold text-sm">
        <AppInitial title={title} />
        {filename ? (
          <Link
            to={appPath(filename, group.label)}
            className="hover:underline [overflow-wrap:anywhere]"
          >
            {title}
            {group.label && ` · ${visiblePath(group.label)}`}
          </Link>
        ) : (
          <span className="[overflow-wrap:anywhere]">{title}</span>
        )}
        {status && status !== "on" && <span className="badge">{STATUS_LABELS[status]}</span>}
      </h2>
      <BlockedList title={title} items={isOpen ? items : items.slice(0, SHORT)} />
      {items.length > SHORT && (
        <button
          type="button"
          className="self-start font-medium text-blue-700 text-sm underline dark:text-blue-300"
          onClick={() => setOpen(!isOpen)}
        >
          {isOpen ? "Show Less" : `Show All ${items.length}`}
        </button>
      )}
    </section>
  );
};

export default BlockedPage;
