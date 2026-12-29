import { AddAppsDialog } from "@web/components/Apps/AddAppsDialog";
import { AppList } from "@web/components/Apps/AppList";
import { OriginFilter } from "@web/components/Apps/OriginFilter";
import path from "@web/routes/path";
import { useActivity } from "@web/state/ActivityProvider";
import { useAppGroups } from "@web/state/AppGroups";
import { useAssistant } from "@web/state/AssistantProvider";
import { useProfiles } from "@web/state/ProfilesProvider";
import { type FC, useEffect, useRef, useState } from "react";
import {
  LuActivity,
  LuBan,
  LuEllipsis,
  LuGraduationCap,
  LuGrid2X2,
  LuHouse,
  LuLayers,
  LuPlus,
  LuRefreshCw,
  LuSearch,
  LuShield,
  LuShieldCheck,
  LuSparkles,
  LuUndo2,
} from "react-icons/lu";
import { NavLink, useNavigate } from "react-router-dom";

const PAGES = [
  { to: path.home, label: "Overview", icon: LuHouse },
  { to: path.apps, label: "Applications", icon: LuGrid2X2 },
  { to: path.firewall, label: "Firewall", icon: LuShield },
  { to: path.blocked, label: "Blocked Actions", icon: LuBan },
  { to: path.sets, label: "Shared Rules", icon: LuLayers },
  { to: path.system, label: "This Machine", icon: LuActivity },
];

export const Sidebar: FC = () => {
  const { overview, isPractice, setPractice, isLoading, isApplying, refresh, drafts } =
    useProfiles();
  const { proposals } = useAssistant();
  const { activity } = useActivity();
  const blocked = activity?.blocked?.filter((item) => !item.was_allowed).length ?? 0;
  const [query, setQuery] = useState("");
  const { filter, setFilter } = useAppGroups();
  const more = useRef<HTMLDetailsElement>(null);
  const [isAdding, setAdding] = useState(false);
  const search = useRef<HTMLInputElement>(null);
  const navigate = useNavigate();

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (!event.ctrlKey || document.querySelector("dialog[open]")) return;
      if (event.key === "f") {
        event.preventDefault();
        search.current?.focus();
      } else if (event.key === "r") {
        // Without this the web view reloads the page and loses the pending changes.
        event.preventDefault();
        if (!isPractice && !isLoading && !isApplying) refresh();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isPractice, isLoading, isApplying, refresh]);

  const switchMode = () => {
    if (more.current) more.current.open = false;
    setPractice(!isPractice);
    setQuery("");
    navigate(path.home);
  };

  return (
    <aside className="flex w-60 shrink-0 flex-col gap-3 border-line border-r bg-white py-4 lg:w-72 dark:bg-slate-900">
      <header className="flex items-center gap-2 px-4">
        <LuShieldCheck aria-hidden className="size-5 text-blue-600 dark:text-blue-400" />
        <div className="flex flex-1 flex-col">
          <span className="font-semibold text-lg leading-tight">Palladium</span>
          <span className="text-slate-600 text-xs dark:text-slate-300">AppArmor</span>
        </div>
        {!isPractice && (
          <button
            type="button"
            className="icon-button"
            onClick={refresh}
            disabled={isLoading || isApplying}
            aria-label="Refresh"
            title="Refresh (Ctrl+R)"
          >
            <LuRefreshCw aria-hidden className={isLoading ? "animate-spin" : ""} />
          </button>
        )}
        <details
          ref={more}
          onKeyDown={(event) => {
            if (event.key !== "Escape" || !event.currentTarget.open) return;
            event.currentTarget.open = false;
            event.currentTarget.querySelector("summary")?.focus();
          }}
          className="relative"
          onBlur={(event) => {
            if (!event.currentTarget.contains(event.relatedTarget))
              event.currentTarget.open = false;
          }}
        >
          <summary
            className="icon-button list-none"
            aria-label="More Palladium Options"
            title="More"
          >
            <LuEllipsis aria-hidden />
          </summary>
          <div className="absolute right-0 z-20 mt-1 min-w-44 rounded-md border border-line bg-white p-1 shadow-lg dark:bg-slate-900">
            <NavLink
              to={path.assistant}
              className={({ isActive }) => `nav-link ${isActive ? "nav-link-active" : ""}`}
              onClick={(event) => {
                if (
                  event.button !== 0 ||
                  event.altKey ||
                  event.ctrlKey ||
                  event.metaKey ||
                  event.shiftKey
                )
                  return;
                if (more.current) {
                  more.current.open = false;
                  more.current.querySelector("summary")?.focus();
                }
              }}
            >
              <LuSparkles aria-hidden className="size-4 shrink-0" />
              Assistant
              <CountBadge count={proposals.length} label="waiting" />
            </NavLink>
            <button
              type="button"
              disabled={isApplying}
              onClick={switchMode}
              className="nav-link w-full"
            >
              <LuGraduationCap aria-hidden /> {isPractice ? "Leave Practice Mode" : "Practice Mode"}
            </button>
          </div>
        </details>
      </header>
      <nav aria-label="Pages" className="px-2">
        {PAGES.map((page) => (
          <NavLink
            key={page.to}
            to={page.to}
            className={({ isActive }) => `nav-link ${isActive ? "nav-link-active" : ""}`}
          >
            <page.icon aria-hidden className="size-4 shrink-0" />
            {page.label}
            {page.to === path.blocked && <CountBadge count={blocked} label="blocked" />}
          </NavLink>
        ))}
      </nav>
      <div className="flex flex-col gap-2 border-line border-t px-4 pt-3">
        <div className="flex items-center justify-between">
          <h2 className="font-semibold text-sm">Applications</h2>
          <button
            type="button"
            className="icon-button"
            aria-label="Add Application"
            title="Add Application"
            disabled={!overview || Boolean(overview.problem)}
            onClick={() => setAdding(true)}
          >
            <LuPlus aria-hidden />
          </button>
        </div>
        <div className="relative">
          <LuSearch aria-hidden className="absolute top-2.5 left-3 size-4 text-slate-400" />
          <input
            ref={search}
            type="search"
            className="field pl-9"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Find an Application"
            aria-label="Find an Application"
            title="Find an Application (Ctrl+F)"
          />
        </div>
        <OriginFilter value={filter} onChange={setFilter} />
      </div>
      {overview ? (
        <AppList overview={overview} drafts={drafts} origin={filter} query={query} />
      ) : (
        <div className="flex-1" />
      )}
      {isPractice && (
        <footer className="border-line border-t px-4 pt-3">
          <button
            type="button"
            className="nav-link w-full"
            onClick={switchMode}
            disabled={isApplying}
          >
            <LuUndo2 aria-hidden /> Leave Practice Mode
          </button>
        </footer>
      )}
      {isAdding && overview && (
        <AddAppsDialog overview={overview} chosen={[]} onClose={() => setAdding(false)} />
      )}
    </aside>
  );
};

const CountBadge: FC<{ count?: number; label?: string }> = ({ count = 0, label }) =>
  count > 0 && (
    <span className="ml-auto rounded-full bg-blue-600 px-2 font-medium text-white text-xs">
      {count}
      <span className="sr-only"> {label}</span>
    </span>
  );
