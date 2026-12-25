import type { Overview, Status } from "@web/api";
import { ActivityChart } from "@web/components/Apps/ActivityChart";
import { RecentActivity } from "@web/components/Blocked/RecentActivity";
import path, { newSetPath } from "@web/routes/path";
import { isInactive, MODES, modes } from "@web/rules/catalog";
import {
  LuChevronRight,
  LuGrid2X2,
  LuLayers,
  LuShieldOff,
  LuSlidersHorizontal,
} from "react-icons/lu";
import { Link } from "react-router-dom";

export function Dashboard({ overview }: { overview: Overview }) {
  return (
    <div className="grid gap-4 min-[1024px]:grid-cols-[minmax(0,1.4fr)_minmax(21rem,1fr)]">
      <ActivityChart />
      <ProtectionSummary overview={overview} />
      <RecentActivity overview={overview} />
      <Shortcuts overview={overview} />
    </div>
  );
}

const COLORS: Record<Status, string> = {
  on: "text-emerald-500",
  watching: "text-blue-500",
  off: "text-slate-400",
  inactive: "text-amber-500",
  unknown: "text-slate-500",
};

function ProtectionSummary({ overview }: { overview: Overview }) {
  const profiles = overview.profiles.flatMap(modes);
  const total = profiles.length;
  let offset = 0;
  const segments = (Object.keys(MODES) as Status[]).map((mode) => {
    const count = profiles.filter((status) => status === mode).length;
    const start = offset;
    offset += count;
    return { mode, count, start };
  });
  return (
    <section className="card flex min-w-0 flex-col">
      <h2 className="font-semibold">Profile Status</h2>
      <div className="mt-3 flex flex-1 flex-wrap items-center justify-around gap-3">
        <div className="relative grid size-32 place-content-center text-center">
          <svg
            aria-hidden="true"
            className="absolute inset-0 -rotate-90"
            viewBox="0 0 100 100"
            fill="none"
            strokeWidth="9"
          >
            <circle cx="50" cy="50" r="44" className="stroke-line" />
            {segments
              .filter((segment) => segment.count)
              .map(({ mode, count, start }) => (
                <circle
                  key={mode}
                  cx="50"
                  cy="50"
                  r="44"
                  className={COLORS[mode]}
                  stroke="currentColor"
                  strokeDasharray={`${(count / total) * 88 * Math.PI} ${88 * Math.PI}`}
                  strokeDashoffset={(-start / total) * 88 * Math.PI}
                />
              ))}
          </svg>
          <span className="font-semibold text-2xl tabular-nums">{total}</span>
          <span className="hint">{total === 1 ? "Profile" : "Profiles"}</span>
        </div>
        <ul className="min-w-36 max-w-60 flex-1">
          {segments.map(({ mode, count }) => (
            <li key={mode}>
              <Link to={`/apps?rules=with&group=all&status=${mode}`} className="nav-link">
                <span className={`size-2 rounded-full bg-current ${COLORS[mode]}`} aria-hidden />
                {MODES[mode]}
                <span className="ml-auto font-medium tabular-nums">{count}</span>
              </Link>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}

function Shortcuts({ overview }: { overview: Overview }) {
  const defaults = overview.sets.some((set) => set.is_default);
  const items = [
    {
      title: "Applications Without Rules",
      icon: LuGrid2X2,
      to: "/apps?rules=without&group=all",
      count: overview.applications.unprotected.length,
    },
    {
      title: "Inactive Profiles",
      icon: LuShieldOff,
      to: "/apps?rules=inactive&group=all",
      count: overview.profiles.filter((profile) => isInactive(overview, profile)).length,
    },
    { title: "Shared Rules", icon: LuLayers, to: path.sets },
    ...(!overview.problem && !defaults
      ? [{ title: "Set Default Rules", icon: LuSlidersHorizontal, to: newSetPath("default") }]
      : []),
  ];
  return (
    <section className="card">
      <h2 className="mb-2 font-semibold">Manage Rules</h2>
      <ul className="-mx-2 divide-y divide-line">
        {items.map((item) => (
          <li key={item.title}>
            <Link className="nav-link gap-3 py-3" to={item.to}>
              <item.icon aria-hidden className="size-4 text-slate-500 dark:text-slate-400" />
              {item.title}
              <span className="ml-auto font-medium tabular-nums">{item.count}</span>
              <LuChevronRight aria-hidden className="size-4 text-slate-400" />
            </Link>
          </li>
        ))}
      </ul>
    </section>
  );
}
