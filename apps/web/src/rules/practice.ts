import type {
  Activity,
  Blocked,
  Fix,
  Mode,
  Origin,
  Overview,
  Profile,
  ReviewedRule,
  Rule,
  RuleSet,
  StoredSet,
} from "@web/api";
import { missingRules } from "@web/rules/changes";
import { CHOICES } from "@web/rules/choices";
import { STATUS_OF } from "@web/rules/limits";
import { baseName } from "@web/rules/names";
import { templates } from "@web/rules/templates";
import { replaceProfile } from "@web/state/drafts";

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
    status: "on",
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

const [viewer, chat, files] = APPS.map(({ path, rules }) => practiceProfile(path, rules));
/** Files came with rules of its own, and is only watched so far. */
const profiles: Profile[] = [
  viewer,
  chat,
  files && {
    ...files,
    app: null,
    status: "watching" as const,
    existing: [`Reading and writing ${HOME} (folder and all subfolders)`],
    sources: `profile files "/usr/bin/files" {\n  owner "${HOME}/**" rwk,\n  # ...\n}\n`,
  },
].filter((profile) => profile !== undefined);

/** Example apps. Nothing done to them leaves the window. */
export const PRACTICE: Overview = {
  problem: null,
  coverage: CHOICES.flatMap(({ category }) => (category ? [{ category, is_supported: true }] : [])),
  abstractions: ["audio", "base", "fonts", "nameservice", "openssl"],
  home: HOME,
  setup: {
    checks: (["kernel", "tools", "service", "helper"] as const).map((step) => ({
      step,
      is_done: true,
    })),
    family: "other",
    has_selinux: false,
  },
  sets: templates(HOME)
    .slice(0, 1)
    .map(({ set }) => practiceSet(set)),
  set_problems: [],
  set_users: {},
  orphan_rules: [],
  profiles,
  applications: {
    subjects: Object.fromEntries(
      APPS.map(({ name, path, origin }, index) => [
        profiles[index]?.filename ?? "",
        { name, path, origin, is_limiting: true },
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
              path: name,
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

export function switchLimits(overview: Overview, profile: Profile, mode: Mode): Overview {
  return replaceProfile(overview, { ...profile, status: STATUS_OF[mode] });
}

const PICTURES = `${HOME}/Pictures`;
const FILM = "/srv/media/Holiday.mkv";

function allow(kind: string, path: string, name: string): ReviewedRule {
  return {
    rule: { kind, path, access: "read" },
    review: {
      title: `Allow reading ${path} (${name})`,
      effect:
        "The application can open and copy it. If the application could already change it, it still can.",
      impact: "standard",
    },
  };
}

type Example = Omit<Blocked, "last"> & { minutes: number };

const EXAMPLES: Example[] = [
  {
    filename: viewer?.filename ?? null,
    profile: "photo-viewer",
    program: "photo-viewer",
    kind: "file",
    title: `change ${PICTURES}/beach.jpg`,
    count: 3,
    minutes: 4,
    was_allowed: false,
    cause: { by: "rule" },
    fixes: [
      {
        add: [
          {
            rule: { kind: "folder", path: PICTURES, access: "write" },
            review: {
              title: `Allow reading and writing ${PICTURES} (folder and all subfolders)`,
              effect: "The application can open it, change it and delete it.",
              impact: "standard",
            },
          },
        ],
        remove: [
          {
            rule: { kind: "folder", path: PICTURES, access: "readonly" },
            review: {
              title: `Read only ${PICTURES} (folder and all subfolders)`,
              effect:
                "The application can open and copy it, but cannot change, rename or delete it.",
              impact: "standard",
            },
          },
        ],
      },
    ],
    note: null,
  },
  {
    filename: files?.filename ?? null,
    profile: "files",
    program: "files",
    kind: "file",
    title: `open ${FILM}`,
    count: 1,
    minutes: 25,
    was_allowed: true,
    cause: { by: "profile" },
    fixes: [
      { add: [allow("file", FILM, "file")], remove: [] },
      { add: [allow("folder", "/srv/media", "folder and all subfolders")], remove: [] },
    ],
    note: null,
  },
  {
    filename: chat?.filename ?? null,
    profile: "chat",
    program: "chat",
    kind: "file",
    title: `open ${HOME}/.ssh/config`,
    count: 12,
    minutes: 190,
    was_allowed: false,
    cause: { by: "set", name: "Default Rules", filename: "default-rules" },
    fixes: [],
    note: null,
  },
];

/** What the example apps ran into, without what the rules allow by now. */
export function practiceActivity(overview: Overview): Activity {
  const blocked = EXAMPLES.flatMap(({ minutes, ...item }) => {
    const profile = overview.profiles.find(({ filename }) => filename === item.filename);
    const isGone = !profile || item.fixes.some((fix) => isApplied(fix, profile.rules));
    return isGone ? [] : [{ ...item, last: Date.now() - minutes * 60_000 }];
  });
  const now = Date.now();
  const timeline = Array.from({ length: 24 }, (_, index) => ({
    start: now - (24 - index) * 3600000,
    blocked: 0,
    observed: 0,
  }));
  for (const item of blocked) {
    const hour = timeline.find((hour) => item.last < hour.start + 3600000);
    if (hour) hour[item.was_allowed ? "observed" : "blocked"] += item.count;
  }
  return { blocked, log_problem: null, restart: [], timeline };
}

function isApplied(fix: Fix, rules: Rule[]): boolean {
  const added = fix.add.map(({ rule }) => rule);
  const removed = fix.remove.map(({ rule }) => rule);
  return (
    missingRules(added, rules).length === 0 &&
    missingRules(removed, rules).length === removed.length
  );
}
