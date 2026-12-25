import type { Origin, Overview, Profile, Status } from "@web/api";
import { isLimiting, profilePath, visiblePath } from "@web/rules/names";

export const MODES = {
  on: "Enforcing",
  watching: "Watch Only",
  off: "Off",
  inactive: "Inactive",
  unknown: "Unknown",
} satisfies Record<Status, string>;

export const FILTERS = {
  all: "All Applications",
  with: "With Rules",
  without: "Without Rules",
  inactive: "Inactive Profiles",
};

export type Catalog = {
  origin: Origin | "all";
  query: string;
  rules: keyof typeof FILTERS;
  descending: boolean;
};

export const initialCatalog: Catalog = {
  origin: "user",
  query: "",
  rules: "all",
  descending: false,
};

export function modes(profile: Profile) {
  return profile.declarations?.length
    ? profile.declarations.map((entry) => entry.status)
    : [profile.status ?? "unknown"];
}

type Appearance = {
  title: (overview: Overview, profile: Profile) => string;
  icon: (profile: Profile) => string | undefined;
  group: (overview: Overview, profile: Profile) => Origin;
};

export type CatalogRow = ({ profile: Profile } | { path: string }) & {
  title: string;
  program: string;
  icon?: string;
  status: Status | "mixed" | "unconfigured" | "unused";
};

export function isInactive(overview: Overview, profile: Profile) {
  return !isLimiting(overview, profile) || modes(profile).includes("inactive");
}

function profileRow(overview: Overview, appearance: Appearance, profile: Profile): CatalogRow {
  const states = modes(profile);
  const status = new Set(states).size > 1 ? "mixed" : states[0];
  return {
    profile,
    title: appearance.title(overview, profile),
    program: profilePath(overview, profile),
    icon: appearance.icon(profile) ?? overview.applications.subjects[profile.filename]?.icon,
    status: isLimiting(overview, profile) ? status : "unused",
  };
}

export function catalogRows(
  overview: Overview,
  appearance: Appearance,
  { origin, query, rules, descending }: Catalog,
  mode?: Status
) {
  const words = query.trim().toLowerCase();
  const matches = (...fields: string[]) =>
    fields.some((field) => field.toLowerCase().includes(words));

  function includeProfile(profile: Profile) {
    if (origin !== "all" && appearance.group(overview, profile) !== origin) return false;
    if (mode && !modes(profile).includes(mode)) return false;
    return rules !== "inactive" || isInactive(overview, profile);
  }
  const rows: CatalogRow[] = [];
  if (rules !== "without") {
    for (const profile of overview.profiles.filter(includeProfile)) {
      rows.push(profileRow(overview, appearance, profile));
    }
  }
  if (!mode && (rules === "all" || rules === "without")) {
    for (const app of overview.applications.unprotected) {
      if (origin !== "all" && origin !== app.origin) continue;
      rows.push({
        title: app.name,
        program: visiblePath(app.path),
        icon: app.icon,
        status: "unconfigured",
        path: app.path,
      });
    }
  }
  return rows
    .filter((row) => {
      if (!words || matches(row.title, row.program)) return true;
      if ("path" in row) return matches(row.path);
      const { name, filename, declarations } = row.profile;
      return (
        matches(name, filename) ||
        declarations?.some((entry) => matches(entry.label, ...entry.attachments))
      );
    })
    .sort((a, b) => (descending ? -1 : 1) * byName.compare(a.title, b.title));
}

const byName = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
