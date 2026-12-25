import type { Origin, Overview, Profile, StoredSet } from "@web/api";

export function baseName(path: string): string {
  const name = path.slice(path.lastIndexOf("/") + 1).replace(/\.appimage$/i, "");
  return name || path;
}

/** What a person calls the app a profile is for. */
export function profileTitle(overview: Overview, profile: Profile): string {
  const name = overview.applications.subjects[profile.filename]?.name;
  return name ?? baseName(profile.app ?? profile.name);
}

export function profileOrigin(overview: Overview, profile: Profile): Origin {
  return overview.applications.subjects[profile.filename]?.origin ?? "system";
}

export function isLimiting(overview: Overview, profile: Profile): boolean {
  return overview.applications.subjects[profile.filename]?.is_limiting ?? true;
}

/** The apps that follow a set, by name. */
export function setUsers(overview: Overview, set: Pick<StoredSet, "filename" | "name">): string[] {
  const files = overview.set_users[set.filename];
  if (files)
    return files.map((filename) => {
      const profile = overview.profiles.find((item) => item.filename === filename);
      return profile ? profileTitle(overview, profile) : filename;
    });
  return overview.profiles
    .filter((profile) =>
      profile.rules.some((rule) => rule.kind === "set" && rule.name === set.name)
    )
    .map((profile) => profileTitle(overview, profile));
}
