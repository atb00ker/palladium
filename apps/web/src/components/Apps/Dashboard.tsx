import type { Overview } from "@web/api";
import { useActivity } from "@web/state/ActivityProvider";
import { Link } from "react-router-dom";

const MODES = [
  ["on", "Enforcing", "bg-emerald-500"],
  ["watching", "Watch Only", "bg-blue-500"],
  ["off", "Off", "bg-slate-400"],
  ["inactive", "Inactive", "bg-amber-500"],
  ["unknown", "Unknown", "bg-slate-500"],
] as const;

export function ProtectionSummary({ overview }: { overview: Overview }) {
  const profiles = overview.profiles.flatMap((profile) =>
    profile.declarations?.length
      ? profile.declarations.map((entry) => entry.status)
      : [profile.status ?? "unknown"]
  );
  return (
    <section className="card">
      <div className="mb-4 flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="font-semibold">Profile Status</h2>
        <Link className="nav-link" to="/apps?rules=without&group=all">
          {overview.applications.unprotected.length} Apps Without Rules
        </Link>
      </div>
      {profiles.length > 0 && (
        <div className="mb-3 flex h-2 overflow-hidden rounded-full bg-slate-200" aria-hidden="true">
          {MODES.map(([mode, , color]) => (
            <div
              key={mode}
              className={color}
              style={{ flexGrow: profiles.filter((item) => item === mode).length }}
            />
          ))}
        </div>
      )}
      <ul className="flex flex-wrap gap-x-4 gap-y-1">
        {MODES.map(([mode, title, color]) => (
          <li key={mode}>
            <Link to={`/apps?rules=with&group=all&status=${mode}`} className="nav-link">
              <span className={`size-2 rounded-full ${color}`} aria-hidden="true" />
              {profiles.filter((item) => item === mode).length} {title}
            </Link>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function ActivitySummary() {
  const { activity } = useActivity();
  const hours = activity?.timeline;
  const max = Math.max(1, ...(hours ?? []).map((hour) => hour.observed + hour.blocked));

  return (
    <section className="card">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="font-semibold">Activity · Last 24 Hours</h2>
        <Link className="nav-link" to="/blocked">
          View Activity
        </Link>
      </div>
      {hours ? (
        <>
          <div className="mt-4 flex h-24 items-end gap-1 border-line border-b" aria-hidden="true">
            {hours.map(({ start, blocked, observed }) => (
              <div
                key={start}
                className="flex flex-1 flex-col justify-end gap-px"
                style={{
                  height: `${(100 * (blocked + observed)) / max}%`,
                }}
                title={`${new Date(start).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })} · ${blocked} blocked · ${observed} observed`}
              >
                <div className="rounded-t bg-blue-500" style={{ flexGrow: observed }} />
                <div className="bg-amber-500" style={{ flexGrow: blocked }} />
              </div>
            ))}
          </div>
          <div className="mt-2 flex flex-wrap gap-4 text-sm">
            <span>{hours.reduce((sum, hour) => sum + hour.blocked, 0)} Blocked</span>
            <span>{hours.reduce((sum, hour) => sum + hour.observed, 0)} Observed</span>
          </div>
        </>
      ) : (
        <p className="hint mt-2">
          {activity ? "Audit history unavailable." : "Waiting for activity."}
        </p>
      )}
      {hours && activity.log_problem && <p className="hint mt-2">Audit history is incomplete.</p>}
    </section>
  );
}
