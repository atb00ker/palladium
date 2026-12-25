import type { Overview } from "@web/api";
import { AppInitial } from "@web/components/Apps/AppLink";
import path, { appPath } from "@web/routes/path";
import { groupBlocked, timeAgo } from "@web/rules/blocked";
import { visiblePath } from "@web/rules/names";
import { useActivity } from "@web/state/ActivityProvider";
import { useAppGroups } from "@web/state/AppGroups";
import { LuChevronRight } from "react-icons/lu";
import { Link } from "react-router-dom";

export function RecentActivity({ overview }: { overview: Overview }) {
  const { activity } = useActivity();
  const groups = useAppGroups();
  const recent = groupBlocked(
    overview,
    [...(activity?.blocked ?? [])].sort((a, b) => b.last - a.last)
  ).slice(0, 4);
  return (
    <section className="card min-w-0">
      <div className="mb-2 flex items-center justify-between gap-2">
        <h2 className="font-semibold">Recent Activity</h2>
        <Link
          className="flex items-center gap-1 font-medium text-blue-700 text-sm hover:underline dark:text-blue-300"
          to={path.blocked}
        >
          View All <LuChevronRight aria-hidden />
        </Link>
      </div>
      {!recent.length && (
        <p className="hint py-10 text-center">
          {!activity
            ? "Reading the system log."
            : activity.log_problem
              ? "No details available."
              : "No actions to review in the last 24 hours."}
        </p>
      )}
      <ul className="-mx-2 divide-y divide-line">
        {recent.map(({ key, filename, title, items, label }) => {
          const profile = overview.profiles.find((item) => item.filename === filename);
          const application = profile ? groups.title(overview, profile) : title;
          const name = label ? `${application} · ${visiblePath(label)}` : application;
          const image =
            profile &&
            (groups.icon(profile) ?? overview.applications.subjects[profile.filename]?.icon);
          const blocked = items.reduce((sum, item) => sum + (item.was_allowed ? 0 : item.count), 0);
          const observed = items.reduce(
            (sum, item) => sum + (item.was_allowed ? item.count : 0),
            0
          );
          return (
            <li key={key}>
              <Link
                className="nav-link gap-3 py-3"
                to={profile ? appPath(profile.filename, label) : path.blocked}
                state={{ showBlocked: true }}
              >
                {image ? (
                  <img className="size-6 rounded object-contain" src={image} alt="" />
                ) : (
                  <AppInitial title={name} />
                )}
                <span className="min-w-0 flex-1 truncate font-medium" title={name}>
                  {name}
                </span>
                <span className="text-xs">
                  {[blocked && `${blocked} blocked`, observed && `${observed} observed`]
                    .filter(Boolean)
                    .join(" · ")}
                </span>
                <span className="hint w-24 text-right">{timeAgo(items[0].last, Date.now())}</span>
              </Link>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
