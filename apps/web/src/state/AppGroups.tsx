import type { Origin, Overview, Profile } from "@web/api";
import type { OriginChoice } from "@web/components/Apps/OriginFilter";
import { type Catalog, FILTERS, initialCatalog } from "@web/rules/catalog";
import { profileOrigin, profileTitle } from "@web/rules/names";
import { createContext, type FC, type ReactNode, useContext, useEffect, useState } from "react";

type Preferences = {
  catalog?: Catalog;
  filter: OriginChoice;
  groups: [string, Origin][];
  appearance?: Record<string, { name?: string; icon?: string }>;
};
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
      catalog: {
        origin:
          saved?.catalog?.origin === "all" || saved?.catalog?.origin === "system"
            ? saved.catalog.origin
            : "user",
        query: typeof saved?.catalog?.query === "string" ? saved.catalog.query.slice(0, 100) : "",
        rules: Object.hasOwn(FILTERS, saved?.catalog?.rules) ? saved.catalog.rules : "all",
        descending: saved?.catalog?.descending === true,
      },
      appearance:
        saved?.appearance && typeof saved.appearance === "object" ? saved.appearance : undefined,
    };
  } catch {
    return empty;
  }
}

/** Saved preferences follow the same application across rule edits and reloads.
 * A different program or declaration in a reused policy file gets its own defaults.
 */
export function applicationIdentity(profile: Profile) {
  const declarations =
    profile.declarations
      ?.map(({ label, attachments }) => JSON.stringify([label, [...attachments].sort()]))
      .sort() ?? [];
  return JSON.stringify([profile.filename, profile.name, profile.app, declarations]);
}

const AppGroups = createContext<ReturnType<typeof usePreferences> | null>(null);

function usePreferences(isPractice: boolean) {
  const [saved, setSaved] = useState(read);
  const [practice, setPractice] = useState(empty);
  const { filter, groups, appearance, catalog = initialCatalog } = isPractice ? practice : saved;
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
    catalog,
    setCatalog: (next: Catalog) => set((current) => ({ ...current, catalog: next })),
    title: (overview: Overview, profile: Profile) => {
      const custom = appearance?.[applicationIdentity(profile)]?.name;
      return typeof custom === "string" && custom.trim() ? custom : profileTitle(overview, profile);
    },
    icon: (profile: Profile) => {
      const image = appearance?.[applicationIdentity(profile)]?.icon;
      return typeof image === "string" && image.startsWith("data:image/png;base64,")
        ? image
        : undefined;
    },
    setAppearance: (profile: Profile, value: { name?: string; icon?: string }) => {
      set((current) => ({
        ...current,
        appearance: { ...current.appearance, [applicationIdentity(profile)]: value },
      }));
    },
    setFilter: (filter: OriginChoice) => set((current) => ({ ...current, filter })),
    group: (overview: Overview, profile: Profile) =>
      overrides.get(applicationIdentity(profile)) ?? profileOrigin(overview, profile),
    override: (profile: Profile) => overrides.get(applicationIdentity(profile)),
    setGroup: (profile: Profile, origin?: Origin) => {
      set((current) => {
        const updated = new Map(current.groups);
        if (origin) updated.set(applicationIdentity(profile), origin);
        else updated.delete(applicationIdentity(profile));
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
