import type { Profile } from "@web/api";
import Button from "@web/components/Button/Button";
import { ProfileLink } from "@web/components/Profiles/ProfileLink";
import path from "@web/routes/path";
import { useProfiles } from "@web/state/ProfilesProvider";
import { type FC, useEffect, useRef, useState } from "react";
import { LuActivity, LuGraduationCap, LuRefreshCw, LuSearch, LuUndo2 } from "react-icons/lu";
import { NavLink, useNavigate } from "react-router-dom";

export const Sidebar: FC = () => {
  const { overview, isPractice, setPractice, isLoading, isApplying, refresh, drafts } =
    useProfiles();
  const [query, setQuery] = useState("");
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

  const words = query.trim().toLowerCase();
  const found = (overview?.profiles ?? []).filter((profile) =>
    `${profile.name} ${profile.filename}`.toLowerCase().includes(words)
  );
  const isReadOnly = (profile: Profile) => Boolean(overview?.problem ?? profile.problem);
  const groups = [
    { label: "Editable", profiles: found.filter((profile) => !isReadOnly(profile)) },
    { label: "Read Only", profiles: found.filter(isReadOnly) },
  ].filter((group) => group.profiles.length > 0);

  const switchMode = () => {
    setPractice(!isPractice);
    setQuery("");
    navigate(path.home);
  };

  return (
    <aside className="flex w-60 shrink-0 flex-col gap-3 border-line border-r bg-white py-4 lg:w-72 dark:bg-slate-900">
      <header className="flex items-center justify-between px-4">
        <span className="font-semibold text-lg">Palladium</span>
        {!isPractice && (
          <button
            type="button"
            className="icon-button"
            onClick={refresh}
            disabled={isLoading || isApplying}
            aria-label="Refresh Profiles"
            title="Refresh Profiles (Ctrl+R)"
          >
            <LuRefreshCw aria-hidden className={isLoading ? "animate-spin" : ""} />
          </button>
        )}
      </header>
      <div className="relative px-4">
        <LuSearch aria-hidden className="absolute top-2.5 left-7 size-4 text-slate-400" />
        <input
          ref={search}
          type="search"
          className="field pl-9"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Find a Profile"
          aria-label="Find a Profile"
          title="Find a Profile (Ctrl+F)"
        />
      </div>
      <nav aria-label="Profiles" className="min-h-0 flex-1 overflow-y-auto px-2">
        {groups.map((group) => (
          <section key={group.label} aria-label={group.label} className="mb-3">
            <h2 className="px-2 py-1 font-medium text-slate-500 text-xs dark:text-slate-400">
              {group.label}
            </h2>
            <ul>
              {group.profiles.map((profile) => (
                <li key={profile.filename}>
                  <ProfileLink
                    profile={profile}
                    hasChanges={profile.filename in drafts}
                    isPractice={isPractice}
                  />
                </li>
              ))}
            </ul>
          </section>
        ))}
        {overview && found.length === 0 && (
          <p className="hint px-2 py-1">{words ? "No matching profiles." : "No profiles."}</p>
        )}
      </nav>
      <footer className="flex flex-col gap-2 border-line border-t px-4 pt-3">
        <NavLink
          to={path.system}
          className={({ isActive }) => `nav-link ${isActive ? "nav-link-active" : ""}`}
        >
          <LuActivity aria-hidden className="size-4 shrink-0" />
          AppArmor Support
        </NavLink>
        <Button variant="white" onClick={switchMode} disabled={isApplying} className="gap-2">
          {isPractice ? <LuUndo2 aria-hidden /> : <LuGraduationCap aria-hidden />}
          {isPractice ? "Leave Practice Mode" : "Practice Mode"}
        </Button>
      </footer>
    </aside>
  );
};
