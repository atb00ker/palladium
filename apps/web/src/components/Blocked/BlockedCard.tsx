import path from "@web/routes/path";
import { groupBlocked } from "@web/rules/blocked";
import { useActivity } from "@web/state/ActivityProvider";
import { useProfiles } from "@web/state/ProfilesProvider";
import type { FC } from "react";
import { LuBan, LuChevronRight } from "react-icons/lu";
import { Link } from "react-router-dom";

/** Leads from the overview to what was blocked, when something was. */
export const BlockedCard: FC = () => {
  const { overview } = useProfiles();
  const { activity } = useActivity();
  const blocked = activity?.blocked?.filter((item) => !item.was_allowed) ?? [];
  if (!overview || blocked.length === 0) return null;
  const names = groupBlocked(overview, blocked).map((group) => group.title);
  const apps = `${names.slice(0, 3).join(", ")}${names.length > 3 ? " and others" : ""}`;

  return (
    <Link to={path.blocked} className="card-link h-auto">
      <LuBan aria-hidden className="size-6 shrink-0 text-blue-600 dark:text-blue-400" />
      <span className="min-w-0 flex-1">
        <span className="block font-semibold">
          {blocked.length === 1 ? "1 Blocked Action" : `${blocked.length} Blocked Actions`}
        </span>
        <span className="hint block">
          {`From ${apps} in the last day. Does an app not work? See what it needs.`}
        </span>
      </span>
      <LuChevronRight aria-hidden className="size-5 shrink-0 text-slate-400" />
    </Link>
  );
};
