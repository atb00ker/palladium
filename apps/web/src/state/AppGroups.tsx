import type { Origin, Overview, Profile } from "@web/api";
import type { OriginChoice } from "@web/components/Apps/OriginFilter";
import { profileOrigin } from "@web/rules/names";
import { createContext, type FC, type ReactNode, useContext, useEffect, useState } from "react";

type Preferences = { filter: OriginChoice; groups: [string, Origin][] };
const KEY = "palladium.app-groups";
const empty: Preferences = { filter: "user", groups: [] };

function read(): Preferences {
  try {
    const saved = JSON.parse(localStorage.getItem(KEY) ?? "null");
    const groups = Array.isArray(saved?.groups)
      ? saved.groups.filter(
          (entry: unknown) =>
            Array.isArray(entry) &&
            typeof entry[0] === "string" &&
            (entry[1] === "user" || entry[1] === "system")
        )
      : [];
    return {
      filter: saved?.filter === "all" || saved?.filter === "system" ? saved.filter : "user",
      groups,
    };
  } catch {
    return empty;
  }
}

const AppGroups = createContext<ReturnType<typeof usePreferences> | null>(null);

function usePreferences(isPractice: boolean) {
  const [saved, setSaved] = useState(read);
  const [practice, setPractice] = useState(empty);
  const { filter, groups } = isPractice ? practice : saved;
  const set = isPractice ? setPractice : setSaved;
  const overrides = new Map(groups);

  useEffect(() => {
    try {
      localStorage.setItem(KEY, JSON.stringify(saved));
    } catch {
      // The current session still works if this WebView cannot save preferences.
    }
  }, [saved]);

  return {
    filter,
    setFilter: (filter: OriginChoice) => set((current) => ({ ...current, filter })),
    group: (overview: Overview, profile: Profile) =>
      overrides.get(profile.filename) ?? profileOrigin(overview, profile),
    override: (profile: Profile) => overrides.get(profile.filename),
    setGroup: (profile: Profile, origin?: Origin) => {
      set((current) => {
        const updated = new Map(current.groups);
        if (origin) updated.set(profile.filename, origin);
        else updated.delete(profile.filename);
        return { ...current, groups: [...updated] };
      });
    },
  };
}

export const AppGroupsProvider: FC<{ children: ReactNode; isPractice: boolean }> = ({
  children,
  isPractice,
}) => <AppGroups.Provider value={usePreferences(isPractice)}>{children}</AppGroups.Provider>;

export function useAppGroups() {
  const groups = useContext(AppGroups);
  if (!groups) throw new Error("useAppGroups needs an AppGroupsProvider");
  return groups;
}
