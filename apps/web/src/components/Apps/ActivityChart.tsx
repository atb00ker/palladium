import type { Activity } from "@web/api";
import path from "@web/routes/path";
import { useActivity } from "@web/state/ActivityProvider";
import { useState } from "react";
import { LuChartNoAxesColumn } from "react-icons/lu";
import { Link } from "react-router-dom";

const HOUR = 3600000;
const clock = new Intl.DateTimeFormat(undefined, {
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
});
type Hours = NonNullable<Activity["timeline"]>;

export function ActivityChart() {
  const { activity } = useActivity();
  const [range, setRange] = useState(24);
  const hours = activity?.timeline?.slice(-range);
  return (
    <section className="card flex min-w-0 flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold">Activity by Hour</h2>
        {hours?.length ? (
          <fieldset className="flex rounded-md bg-slate-100 p-0.5 dark:bg-slate-900">
            <legend className="sr-only">Activity Range</legend>
            {[6, 12, 24].map((length) => (
              <button
                type="button"
                key={length}
                aria-label={`Last ${length} Hours`}
                aria-pressed={range === length}
                className="rounded px-2.5 py-1 font-medium text-slate-600 text-xs focus-visible:outline-blue-500 aria-pressed:bg-white aria-pressed:text-slate-900 aria-pressed:shadow-sm dark:text-slate-400 dark:aria-pressed:bg-slate-600 dark:aria-pressed:text-white"
                onClick={() => setRange(length)}
              >
                {length}h
              </button>
            ))}
          </fieldset>
        ) : null}
      </div>
      {hours?.length ? (
        <Histogram key={range} hours={hours} />
      ) : (
        <p className="hint my-auto text-center">
          {activity ? "Audit history unavailable." : "Reading the system log."}
        </p>
      )}
      {activity?.log_problem && (
        <Link
          to={path.blocked}
          className="text-blue-700 text-xs hover:underline dark:text-blue-300"
        >
          {hours?.length ? "Incomplete history · " : ""}System Log Help
        </Link>
      )}
    </section>
  );
}

function Histogram({ hours }: { hours: Hours }) {
  const [hover, setHover] = useState<number>();
  const [cursor, setCursor] = useState<number>();
  const blocked = hours.reduce((sum, item) => sum + item.blocked, 0);
  const observed = hours.reduce((sum, item) => sum + item.observed, 0);
  const max = Math.max(...hours.map((item) => item.blocked + item.observed));
  if (!max)
    return (
      <div className="hint flex min-h-32 flex-1 flex-col items-center justify-center gap-2">
        <LuChartNoAxesColumn aria-hidden className="size-6 text-slate-400" />
        No events recorded in the last {hours.length} hours.
      </div>
    );
  const scale = Math.ceil(max / 2) * 2;
  const position = hover ?? cursor;
  const selected = position !== undefined ? hours[position] : undefined;
  return (
    <>
      <div className="flex flex-wrap gap-x-5 gap-y-1 text-sm tabular-nums">
        <span className="flex items-center gap-1.5">
          <span aria-hidden className="size-2 rounded-sm bg-orange-500" />
          <strong>{blocked}</strong> Blocked
        </span>
        <span className="flex items-center gap-1.5">
          <span aria-hidden className="size-2 rounded-sm bg-blue-500" />
          <strong>{observed}</strong> Observed
        </span>
      </div>
      <div className="mt-1 flex min-h-28 flex-1 gap-2">
        <div
          aria-hidden
          className="hint -mt-2 mb-4 flex flex-col justify-between text-right tabular-nums"
        >
          <span>{scale}</span>
          <span>{scale / 2}</span>
          <span>0</span>
        </div>
        <div className="flex min-w-0 flex-1 flex-col">
          <div className="relative flex flex-1 border-line border-y focus-within:outline-2 focus-within:outline-blue-500">
            <div className="absolute inset-x-0 top-1/2 border-line border-t border-dashed" />
            {hours.map(({ start, blocked, observed }, i) => (
              <div
                key={start}
                className="relative flex flex-1 flex-col items-center justify-end rounded-t hover:bg-slate-100 dark:hover:bg-slate-700"
                aria-hidden
                onMouseEnter={() => setHover(i)}
                onMouseLeave={() => setHover(undefined)}
              >
                <div
                  className="w-2/3 max-w-7 rounded-t-sm bg-blue-500"
                  style={{ height: `${(100 * observed) / scale}%` }}
                />
                <div
                  className={`w-2/3 max-w-7 bg-orange-500 ${observed ? "" : "rounded-t-sm"}`}
                  style={{ height: `${(100 * blocked) / scale}%` }}
                />
              </div>
            ))}
            <input
              type="range"
              aria-label="Inspect Hour"
              className="pointer-events-none absolute inset-0 size-full opacity-0"
              min={0}
              max={hours.length - 1}
              value={cursor ?? hours.length - 1}
              aria-valuetext={
                selected &&
                `${clock.format(selected.start)}, ${selected.blocked} blocked, ${selected.observed} observed`
              }
              onFocus={() => setCursor(hours.length - 1)}
              onChange={(event) => {
                setHover(undefined);
                setCursor(Number(event.target.value));
              }}
              onBlur={() => setCursor(undefined)}
            />
            {selected && (
              <div
                aria-hidden
                className="pointer-events-none absolute inset-x-0 -top-1 mx-auto w-fit rounded bg-slate-900 px-2 py-1 text-white text-xs shadow-sm dark:bg-slate-700"
              >
                {clock.format(selected.start)}–{clock.format(selected.start + HOUR)} ·{" "}
                {selected.blocked} blocked · {selected.observed} observed
              </div>
            )}
          </div>
          <div aria-hidden className="hint mt-1 flex justify-between tabular-nums">
            {[0, 1, 2, 3, 4].map((index) => (
              <span key={index}>
                {clock.format(hours[0].start + (index * hours.length * HOUR) / 4)}
              </span>
            ))}
          </div>
        </div>
      </div>
      <ul className="sr-only" aria-label="Hourly Activity">
        {hours.map((hour) => (
          <li key={hour.start}>
            {clock.format(hour.start)} to {clock.format(hour.start + HOUR)}, {hour.blocked} blocked,{" "}
            {hour.observed} observed
          </li>
        ))}
      </ul>
    </>
  );
}
