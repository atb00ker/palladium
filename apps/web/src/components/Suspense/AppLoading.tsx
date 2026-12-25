import "@web/components/Suspense/loading.css";

const APPS = [12, 46, 80].flatMap((x) => [6, 44].map((y) => ({ x, y })));
const SHIELD = "M0-9c3 2.5 5 3 8 3.5V1c0 4.5-3 7.5-8 9.5C-5 8.5-8 5.5-8 1v-6.5c3-.5 5-1 8-3.5Z";

/** One app after the other gets its shield. */
export function AppLoading({ label = "Looking at Your Applications" }: { label?: string }) {
  return (
    <div role="status" className="app-loading">
      <svg aria-hidden="true" className="app-loading-art" viewBox="0 0 120 80">
        {APPS.map(({ x, y }, index) => (
          <g key={`${x}-${y}`}>
            <rect className="art-panel" x={x} y={y} width={28} height={28} rx={7} />
            <g transform={`translate(${x + 14} ${y + 13.5})`}>
              <path
                className="art-accent art-on"
                d={SHIELD}
                style={{ animationDelay: `${index * 0.22}s` }}
              />
            </g>
          </g>
        ))}
      </svg>
      {label}
    </div>
  );
}
