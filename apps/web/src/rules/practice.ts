import type { Origin, Overview, Profile, Rule, RuleSet, StoredSet } from "@web/api";
import { CHOICES } from "@web/rules/choices";
import { baseName } from "@web/rules/names";
import { templates } from "@web/rules/templates";

const HOME = "/home/example";

/** The profile an app gets in Practice Mode. */
export function practiceProfile(path: string, rules: Rule[]): Profile {
  return {
    filename: `practice.${path.replaceAll(/[^A-Za-z0-9]+/g, "-")}`,
    name: path,
    app: path,
    rules,
    revision: "practice",
    problem: null,
    existing: ["Allows everything that your rules do not block"],
    sources: `profile "${path}" {\n  file,\n  network,\n  # ...\n}\n`,
  };
}

export function practiceSet(set: RuleSet): StoredSet {
  return {
    ...set,
    filename: set.name.toLowerCase().replaceAll(/[^a-z0-9]+/g, "-"),
    revision: "practice",
  };
}

const APPS: { name: string; path: string; origin: Origin; rules: Rule[] }[] = [
  {
    name: "Photo Viewer",
    path: "/usr/bin/photo-viewer",
    origin: "user",
    rules: [
      { kind: "set", name: "Default Rules" },
      { kind: "network", access: "block" },
      { kind: "folder", path: `${HOME}/Pictures`, access: "readonly" },
    ],
  },
  {
    name: "Chat",
    path: `${HOME}/Apps/Chat.AppImage`,
    origin: "user",
    rules: [
      { kind: "set", name: "Default Rules" },
      { kind: "folder", path: `${HOME}/Documents`, access: "block" },
    ],
  },
  { name: "Files", path: "/usr/bin/files", origin: "system", rules: [] },
];

const profiles = APPS.map(({ path, rules }) => practiceProfile(path, rules));

/** Example apps. Nothing done to them leaves the window. */
export const PRACTICE: Overview = {
  problem: null,
  coverage: CHOICES.flatMap(({ category }) => (category ? [{ category, is_supported: true }] : [])),
  abstractions: ["audio", "base", "fonts", "nameservice", "openssl"],
  home: HOME,
  sets: templates(HOME)
    .slice(0, 1)
    .map(({ set }) => practiceSet(set)),
  profiles,
  applications: {
    subjects: Object.fromEntries(
      APPS.map(({ name, origin }, index) => [
        profiles[index]?.filename ?? "",
        { name, origin, is_limiting: true },
      ])
    ),
    unprotected: [
      { name: "Music Player", path: "/usr/bin/music-player", origin: "user" },
      { name: "Notes", path: `${HOME}/Apps/Notes.AppImage`, origin: "user" },
      { name: "Weather", path: "/opt/weather/weather", origin: "user" },
      { name: "Calculator", path: "/usr/bin/calculator", origin: "system" },
    ],
  },
};

/** Practice Mode's answer to adding apps. */
export function protectApps(overview: Overview, paths: string[], rules: Rule[]): Overview {
  const { subjects, unprotected } = overview.applications;
  const added = paths.map((path) => practiceProfile(path, rules));
  const known = new Map(unprotected.map((item) => [item.path, item]));
  return {
    ...overview,
    profiles: [...overview.profiles, ...added],
    applications: {
      unprotected: unprotected.filter((item) => !paths.includes(item.path)),
      subjects: {
        ...subjects,
        ...Object.fromEntries(
          added.map(({ filename, name }) => [
            filename,
            {
              name: known.get(name)?.name ?? null,
              origin: known.get(name)?.origin ?? "user",
              is_limiting: true,
            },
          ])
        ),
      },
    },
  };
}

export function releaseApp(overview: Overview, profile: Profile): Overview {
  const subject = overview.applications.subjects[profile.filename];
  return {
    ...overview,
    profiles: overview.profiles.filter((item) => item !== profile),
    applications: {
      ...overview.applications,
      unprotected: [
        ...overview.applications.unprotected,
        {
          name: subject?.name ?? baseName(profile.name),
          path: profile.name,
          origin: subject?.origin ?? "user",
        },
      ],
    },
  };
}

export function storeSet(overview: Overview, set: RuleSet): Overview {
  const stored = practiceSet(set);
  return {
    ...overview,
    sets: [...overview.sets.filter((item) => item.filename !== stored.filename), stored],
  };
}
