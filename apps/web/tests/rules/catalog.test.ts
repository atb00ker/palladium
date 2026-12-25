import { expect, test } from "@rstest/core";
import type { Overview, Profile } from "@web/api";
import { catalogRows, initialCatalog, modes } from "@web/rules/catalog";
import { profileOrigin, profileTitle } from "@web/rules/names";
import { PRACTICE, practiceActivity } from "@web/rules/practice";

const appearance = { title: profileTitle, group: profileOrigin, icon: () => undefined };

test("the catalog sorts one list across apps with and without rules", () => {
  const rows = catalogRows(PRACTICE, appearance, initialCatalog);
  expect(rows.map((row) => row.title)).toEqual([
    "Chat",
    "Music Player",
    "Notes",
    "Photo Viewer",
    "Weather",
  ]);
  expect(rows.map((row) => row.status)).toEqual([
    "on",
    "unconfigured",
    "unconfigured",
    "on",
    "unconfigured",
  ]);
  const reversed = catalogRows(PRACTICE, appearance, { ...initialCatalog, descending: true });
  expect(reversed).toEqual([...rows].reverse());
  const system = catalogRows(PRACTICE, appearance, { ...initialCatalog, origin: "system" });
  expect(system.map((row) => row.title)).toEqual(["Calculator", "Files"]);
  expect(
    catalogRows(PRACTICE, appearance, { ...initialCatalog, rules: "without", query: "appimage" })
  ).toMatchObject([{ title: "Notes", path: "/home/example/Apps/Notes.AppImage" }]);
});

test("dashboard filters match individual declarations, with one row per file", () => {
  const mixed: Profile = {
    ...PRACTICE.profiles[0],
    status: null,
    declarations: [
      { label: "reader", attachments: ["/opt/Reader"], status: "on", text: "" },
      { label: "writer", attachments: ["/opt/Writer/*"], status: "inactive", text: "" },
    ],
  };
  const overview: Overview = {
    ...PRACTICE,
    profiles: [mixed, { ...PRACTICE.profiles[1], status: null }],
  };
  expect(overview.profiles.flatMap(modes)).toEqual(["on", "inactive", "unknown"]);
  const settings = { ...initialCatalog, query: "/opt/writer" };
  expect(catalogRows(overview, appearance, settings, "inactive")).toMatchObject([
    { profile: mixed, status: "mixed" },
  ]);
  expect(catalogRows(overview, appearance, settings, "watching")).toHaveLength(0);
  expect(catalogRows(overview, appearance, { ...initialCatalog, rules: "inactive" })).toMatchObject(
    [{ profile: mixed }]
  );
  expect(catalogRows(overview, appearance, initialCatalog, "unknown")).toMatchObject([
    { title: "Chat" },
  ]);
});

test("an inactive program stays inspectable and keeps its custom name", () => {
  const profile = PRACTICE.profiles[0];
  const overview = {
    ...PRACTICE,
    applications: {
      ...PRACTICE.applications,
      subjects: {
        [profile.filename]: {
          ...PRACTICE.applications.subjects[profile.filename],
          is_limiting: false,
        },
      },
    },
  };
  const rows = catalogRows(
    overview,
    { ...appearance, title: () => "Pictures" },
    { ...initialCatalog, rules: "inactive", query: "pictures" }
  );
  expect(rows).toMatchObject([{ profile, title: "Pictures", status: "unused" }]);
});

test("practice mode shows example attempts over the last day", () => {
  const hours = practiceActivity(PRACTICE).timeline;
  expect(hours).toHaveLength(24);
  expect(hours?.reduce((sum, hour) => sum + hour.blocked, 0)).toBe(15);
  expect(hours?.reduce((sum, hour) => sum + hour.observed, 0)).toBe(1);
});
