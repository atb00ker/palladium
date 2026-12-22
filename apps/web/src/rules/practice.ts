import type { Overview, Profile } from "@web/api";
import { CHOICES } from "@web/rules/choices";

function example(profile: Partial<Profile> & Pick<Profile, "filename" | "name">): Profile {
  return {
    rules: [],
    revision: "practice",
    problem: null,
    existing: ["Includes common libraries, devices and basic system services"],
    sources: `profile ${profile.filename} {\n  include <abstractions/base>\n}\n`,
    ...profile,
  };
}

/** Example profiles. Nothing done to them leaves the window. */
export const PRACTICE: Overview = {
  problem: null,
  coverage: CHOICES.flatMap(({ category }) => (category ? [{ category, is_supported: true }] : [])),
  abstractions: ["audio", "base", "fonts", "nameservice", "openssl"],
  profiles: [
    example({
      filename: "practice.photo",
      name: "Photo Viewer",
      rules: [
        { kind: "folder", path: "/home/example/Pictures", access: "read" },
        { kind: "file", path: "/home/example/Documents/photo-notes.txt", access: "write" },
        { kind: "network", access: "block" },
      ],
      existing: [
        "Allow read · /usr/share/icons (all descendants)",
        "Allow read · /usr/share/mime (all descendants)",
        "Allow Unix sockets",
      ],
      sources:
        'profile practice.photo {\n  "/usr/share/icons/**" r,\n  "/usr/share/mime/**" r,\n  unix,\n}\n',
    }),
    example({
      filename: "practice.notes",
      name: "Notes",
      rules: [{ kind: "folder", path: "/home/example/Documents/Notes", access: "write" }],
    }),
    example({ filename: "practice.music", name: "Music Player" }),
    example({
      filename: "practice.backup",
      name: "Backup Utility",
      rules: [
        { kind: "folder", path: "/home/example/Backups", access: "write" },
        { kind: "execute", path: "/usr/bin/rsync", transition: "inherit" },
      ],
    }),
  ],
};
